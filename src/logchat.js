'use strict';
// 0.6.7 "Ask the logs": an admin chatbot over this server's records. The model never writes SQL. It can only call a fixed set of
// read-only tools whose SQL is written here with parameters and whitelisted columns; results are capped, every row carries an id the
// answer must cite, and every question and every tool query is written to the admin audit log.
// Providers: external (any OpenAI-compatible API, with an encrypted key), LAN (Ollama or OpenAI-compatible on your network) or local
// (a model on this server, 127.0.0.1). External means the question and the rows the tools return are sent to that provider.
const net = require('net');
const { httpErr } = require('./store');

const ROW_CAP = 50;          // per tool call
const TOTAL_CAP = 200;       // per question
const MAX_STEPS = 6;         // tool rounds per question
const TEXT_CAP = 300;        // characters of a record message given to the model
const GROUPS = { type: 'type', kind: 'kind', name: 'name', level: 'level', device: 'device_id', user: 'actor', model: 'model', provider: 'provider', day: "to_char(date_trunc('day', ts), 'YYYY-MM-DD')", hour: "to_char(date_trunc('hour', ts), 'YYYY-MM-DD HH24:00')" };
const TYPES = ['conversation', 'event', 'log', 'metric', 'admin'];

const FILTERS = { type: { type: 'string', enum: TYPES }, kind: { type: 'string', description: 'event kind, e.g. web_resource_view, model_change, system' }, device: { type: 'string' }, user: { type: 'string' }, model: { type: 'string' }, provider: { type: 'string' }, level: { type: 'string', enum: ['trace', 'debug', 'info', 'warn', 'error', 'fatal'] }, name: { type: 'string' }, since: { type: 'string', description: 'ISO date/time' }, until: { type: 'string', description: 'ISO date/time' } };
const TOOLS = [
  { name: 'search_records', description: 'Find individual records (newest first). Returns at most 50 rows with their id, time, type, kind, name, level, device, user, model and a short message. Conversation text is never returned.', parameters: { type: 'object', properties: { ...FILTERS, text: { type: 'string', description: 'words to search in the message' }, limit: { type: 'integer', minimum: 1, maximum: ROW_CAP } } } },
  { name: 'count_records', description: 'Count records, optionally grouped by one field (type, kind, name, level, device, user, model, provider, day, hour). Returns at most 50 groups, largest first.', parameters: { type: 'object', properties: { ...FILTERS, group_by: { type: 'string', enum: Object.keys(GROUPS) } } } },
  { name: 'list_devices', description: 'List the hosts that report to this server: id, name, hostname, OS, app version, last seen, data mode and country. At most 50.', parameters: { type: 'object', properties: { text: { type: 'string', description: 'part of the id, name or hostname' } } } },
];

function filtersSql(a, w, p) {
  const add = (sql, v) => { p.push(v); w.push(sql.replace('?', '$' + p.length)); };
  if (a.type) { if (!TYPES.includes(a.type)) throw httpErr(400, 'unknown type'); add('type = ?', a.type); }
  for (const [k, col] of [['kind', 'kind'], ['device', 'device_id'], ['user', 'actor'], ['model', 'model'], ['provider', 'provider'], ['level', 'level'], ['name', 'name']]) if (a[k] != null && a[k] !== '') add(`${col} = ?`, String(a[k]).slice(0, 200));
  for (const [k, op] of [['since', '>='], ['until', '<']]) if (a[k]) { const d = new Date(a[k]); if (!Number.isFinite(d.getTime())) throw httpErr(400, `${k} must be a date`); add(`ts ${op} ?`, d.toISOString()); }
}

function checkUrl(provider, raw) {
  let u; try { u = new URL(String(raw || '')); } catch { throw httpErr(400, 'enter the address of the model API, for example https://api.openai.com/v1'); }
  if (u.username || u.password) throw httpErr(400, 'put the key in the key field, not in the address');
  const host = u.hostname.replace(/^\[|\]$/g, ''); const loop = host === 'localhost' || host === '::1' || /^127\./.test(host);
  const priv = loop || /^10\./.test(host) || /^192\.168\./.test(host) || /^172\.(1[6-9]|2\d|3[01])\./.test(host) || /^(fc|fd)/i.test(host) || /\.(local|lan|internal|home\.arpa)$/i.test(host) || (!net.isIP(host) && !host.includes('.'));
  if (provider === 'external' && u.protocol !== 'https:') throw httpErr(400, 'an external provider must use https');
  if (provider === 'lan' && !priv) throw httpErr(400, 'a LAN provider must be on a private address (10.x, 172.16-31.x, 192.168.x, .local or a short host name); use External for anything else');
  if (provider === 'local' && !loop) throw httpErr(400, 'a local model must be on this server (127.0.0.1 or localhost)');
  if (!['http:', 'https:'].includes(u.protocol)) throw httpErr(400, 'the address must start with http:// or https://');
  return u.toString().replace(/\/+$/, '');
}

function createLogChat({ db, store, cipher, fetchImpl = (...a) => fetch(...a) }) {
  async function cfg() { return (await db.get('SELECT * FROM log_chat_config WHERE id = 1')) || { provider: 'off', api_style: 'openai' }; }
  const apiBase = (c) => (c.api_style === 'ollama' && !/\/v1$/.test(c.base_url) ? c.base_url + '/v1' : c.base_url);
  function view(c) {
    return { provider: c.provider, apiStyle: c.api_style, baseUrl: c.base_url || null, model: c.model || null, hasKey: !!c.key_enc, key: c.key_enc ? '••••' + (c.key_last4 || '') : null, dailyLimit: c.daily_limit || null, maxRows: c.max_rows || null, updatedAt: c.updated_at || null, updatedBy: c.updated_by || null,
      dataNotice: c.provider === 'external' ? 'External provider: your questions and the log rows the tools return are sent to this provider.' : c.provider === 'off' ? null : 'This model runs on your own network: questions and log rows stay on your network.', tools: TOOLS.map((t) => t.name), limits: { rowsPerQuery: ROW_CAP, rowsPerQuestion: TOTAL_CAP, steps: MAX_STEPS } };
  }
  async function get() { return view(await cfg()); }
  async function put(b, actor) {
    const cur = await cfg(); const provider = String(b.provider || cur.provider || 'off');
    if (!['off', 'external', 'lan', 'local'].includes(provider)) throw httpErr(400, 'provider must be off, external, lan or local');
    const apiStyle = b.apiStyle ? String(b.apiStyle) : (cur.api_style || 'openai'); if (!['openai', 'ollama'].includes(apiStyle)) throw httpErr(400, 'API style must be openai or ollama');
    let baseUrl = null; let model = null; let keyEnc = cur.key_enc || null; let last4 = cur.key_last4 || null;
    if (provider !== 'off') {
      baseUrl = checkUrl(provider, b.baseUrl !== undefined ? b.baseUrl : cur.base_url);
      model = String(b.model !== undefined ? b.model : cur.model || '').trim(); if (!model || model.length > 200) throw httpErr(400, 'choose a model');
    }
    if (b.apiKey === null || b.clearKey === true || provider !== 'external') { keyEnc = null; last4 = null; }   // keys are only kept for an external provider
    if (typeof b.apiKey === 'string' && b.apiKey.trim()) { if (!cipher || !cipher.enabled) throw httpErr(400, 'the server master key is not configured, so a key cannot be stored'); keyEnc = cipher.encrypt(b.apiKey.trim()); last4 = b.apiKey.trim().slice(-4); }
    const lim = (x) => (x === null || x === '' || x === undefined ? null : Math.max(1, Math.min(100000, Math.floor(Number(x)) || 1)));
    await db.run(`INSERT INTO log_chat_config (id, provider, api_style, base_url, model, key_enc, key_last4, daily_limit, max_rows, updated_at, updated_by) VALUES (1,$1,$2,$3,$4,$5,$6,$7,$8,now(),$9)
      ON CONFLICT (id) DO UPDATE SET provider = $1, api_style = $2, base_url = $3, model = $4, key_enc = $5, key_last4 = $6, daily_limit = $7, max_rows = $8, updated_at = now(), updated_by = $9`,
    [provider, apiStyle, baseUrl, model, keyEnc, last4, b.dailyLimit !== undefined ? lim(b.dailyLimit) : cur.daily_limit || null, b.maxRows !== undefined ? lim(b.maxRows) : cur.max_rows || null, actor.subject]);
    await store.audit('logchat.config', actor, { provider, apiStyle, baseUrl, model, key: keyEnc ? (keyEnc === cur.key_enc ? 'unchanged' : 'set') : 'none' }, `Ask the logs provider set to ${provider}${model ? ' (' + model + ' at ' + baseUrl + ')' : ''}`);
    return get();
  }
  function headers(c) { const h = { 'content-type': 'application/json' }; if (c.key_enc) h.authorization = 'Bearer ' + cipher.decrypt(c.key_enc); return h; }
  async function call(c, url, init = {}) {
    let r; try { r = await fetchImpl(url, { ...init, headers: headers(c), signal: AbortSignal.timeout(init.timeoutMs || 90000) }); } catch (err) { throw httpErr(502, `could not reach the model at ${c.base_url}: ${err.name === 'TimeoutError' ? 'timed out' : err.message}`); }
    const text = await r.text(); let j = null; try { j = JSON.parse(text); } catch {}
    if (!r.ok) throw httpErr(502, `the model API answered ${r.status}${j && j.error ? ': ' + String(j.error.message || j.error).slice(0, 300) : ''}`);
    return j;
  }
  // test connection: lists the models the provider offers (OpenAI /models, or Ollama /api/tags)
  async function test(b = {}, actor) {
    const cur = await cfg(); const provider = b.provider || cur.provider; if (provider === 'off') throw httpErr(400, 'choose a provider first');
    const c = { ...cur, provider, api_style: b.apiStyle || cur.api_style || 'openai', base_url: checkUrl(provider, b.baseUrl || cur.base_url), key_enc: typeof b.apiKey === 'string' && b.apiKey.trim() ? cipher.encrypt(b.apiKey.trim()) : (provider === 'external' ? cur.key_enc : null) };
    let models = [];
    if (c.api_style === 'ollama') { const j = await call(c, c.base_url.replace(/\/v1$/, '') + '/api/tags', { timeoutMs: 15000 }); models = ((j && j.models) || []).map((m) => m.name || m.model).filter(Boolean); }
    else { const j = await call(c, apiBase(c) + '/models', { timeoutMs: 15000 }); models = ((j && j.data) || []).map((m) => m.id).filter(Boolean); }
    if (actor) await store.audit('logchat.test', actor, { provider, baseUrl: c.base_url, models: models.length }, `Tested the Ask the logs connection to ${c.base_url}: ${models.length} model(s)`);
    return { ok: true, models: models.slice(0, 500) };
  }

  // ---- the read-only tools ----
  async function runTool(name, a, role) {
    a = a && typeof a === 'object' ? a : {};
    if (name === 'search_records') {
      const limit = Math.max(1, Math.min(ROW_CAP, Number(a.limit) || 20));
      const f = { limit }; for (const k of ['type', 'kind', 'device', 'model', 'provider', 'level', 'name', 'since', 'until']) if (a[k]) f[k] = a[k]; if (a.user) f.actor = a.user; if (a.text) f.q = String(a.text).slice(0, 200);
      if (f.type && !TYPES.includes(f.type)) throw httpErr(400, 'unknown type');
      const r = await store.search(f, role);
      return r.records.map((x) => ({ id: '#' + x.seq, ts: x.ts, type: x.type, kind: x.kind || undefined, name: x.name || undefined, level: x.level || undefined, device: x.device_id || undefined, user: x.actor || undefined, model: x.model || undefined, provider: x.provider || undefined, message: x.type === 'conversation' ? undefined : (x.message ? String(x.message).slice(0, TEXT_CAP) : undefined) }));
    }
    if (name === 'count_records') {
      const w = []; const p = []; filtersSql(a, w, p); const W = w.length ? 'WHERE ' + w.join(' AND ') : '';
      if (a.group_by) { const col = GROUPS[a.group_by]; if (!col) throw httpErr(400, 'unknown group_by');
        return (await db.all(`SELECT ${col} AS k, count(*)::int AS n FROM records ${W} GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT ${ROW_CAP}`, p)).map((x) => ({ id: `${a.group_by}=${x.k == null ? '(none)' : x.k}`, [a.group_by]: x.k, count: x.n })); }
      const r = await db.get(`SELECT count(*)::int AS n, min(ts) AS first, max(ts) AS last FROM records ${W}`, p); return [{ id: 'count', count: r.n, first: r.first, last: r.last }];
    }
    if (name === 'list_devices') {
      const p = []; let W = ''; if (a.text) { p.push('%' + String(a.text).slice(0, 100).replace(/[%_\\]/g, (c) => '\\' + c) + '%'); W = 'WHERE id ILIKE $1 OR name ILIKE $1 OR hostname ILIKE $1'; }
      return (await db.all(`SELECT id, name, hostname, os, app_version, last_seen, data_mode, data_country FROM devices ${W} ORDER BY last_seen DESC NULLS LAST LIMIT ${ROW_CAP}`, p)).map((d) => ({ id: 'device:' + d.id, ...d }));
    }
    throw httpErr(400, 'unknown tool ' + name);
  }
  const SYSTEM = `You answer questions about the logs and activity records of a GT Edge Endpoint Manager server. You have no other knowledge of this data.
Use only the tools to look things up; never invent records, counts, users or devices. The tools are read-only and capped.
Every fact in your answer must cite the id of the row it came from in square brackets, for example [#1234], [device:LAB-PC-07] or [model=gpt-4o].
If the tools return nothing relevant, say so plainly. Today is ${'{today}'} (UTC). Keep answers short.`;

  async function ask(question, actor) {
    const c = await cfg(); if (c.provider === 'off') throw httpErr(409, 'Ask the logs is off. An admin can choose a model provider under Settings, Ask the logs.');
    const q = String(question || '').trim(); if (!q) throw httpErr(400, 'ask a question'); if (q.length > 4000) throw httpErr(400, 'keep the question under 4000 characters');
    if (c.daily_limit) {
      const u = await db.get(`INSERT INTO log_chat_usage (day, subject, questions) VALUES (current_date, $1, 1) ON CONFLICT (day, subject) DO UPDATE SET questions = log_chat_usage.questions + 1 RETURNING questions`, [actor.subject]);
      if (u.questions > c.daily_limit) throw httpErr(429, `you have asked ${c.daily_limit} questions today, the limit an admin set`);
    }
    const total = Math.min(TOTAL_CAP, c.max_rows || TOTAL_CAP);
    await store.audit('logchat.ask', actor, { provider: c.provider, model: c.model, baseUrl: c.base_url, chars: q.length }, `Asked the logs (${c.provider}, ${c.model}): ${q.slice(0, 300)}`);
    const messages = [{ role: 'system', content: SYSTEM.replace('{today}', new Date().toISOString().slice(0, 10)) }, { role: 'user', content: q }];
    const tools = TOOLS.map((t) => ({ type: 'function', function: t }));
    const queries = []; const seen = new Map(); let rowsUsed = 0; let answer = null; let nudged = false;
    for (let step = 0; step < MAX_STEPS + 1; step++) {
      const j = await call(c, apiBase(c) + '/chat/completions', { method: 'POST', body: JSON.stringify({ model: c.model, messages, tools, tool_choice: step < MAX_STEPS ? 'auto' : 'none', temperature: 0 }) });
      const m = j && j.choices && j.choices[0] && j.choices[0].message; if (!m) throw httpErr(502, 'the model API gave an answer this server does not understand');
      const calls = m.tool_calls || [];
      if (!calls.length) {
        if (!queries.length && !nudged) { nudged = true; messages.push({ role: 'assistant', content: m.content || '' }, { role: 'user', content: 'Look it up with the tools first; answer only from what they return, citing row ids.' }); continue; }
        answer = String(m.content || '').trim(); break;
      }
      messages.push({ role: 'assistant', content: m.content || null, tool_calls: calls });
      for (const tc of calls) {
        let args = {}; try { args = typeof tc.function.arguments === 'string' ? JSON.parse(tc.function.arguments || '{}') : (tc.function.arguments || {}); } catch {}
        let rows; let error = null;
        if (rowsUsed >= total) { rows = []; error = `row budget of ${total} for this question is used up`; }
        else { try { rows = (await runTool(tc.function.name, args, actor.role)).slice(0, total - rowsUsed); } catch (err) { rows = []; error = err.message; } }
        rowsUsed += rows.length; for (const r of rows) seen.set(r.id, r);
        queries.push({ tool: tc.function.name, args, rows: rows.length, error });
        await store.audit('logchat.query', actor, { tool: tc.function.name, args, rows: rows.length, ids: rows.slice(0, 50).map((r) => r.id), error }, `Ask the logs ran ${tc.function.name} (${rows.length} row${rows.length === 1 ? '' : 's'})`);
        messages.push({ role: 'tool', tool_call_id: tc.id, content: JSON.stringify(error ? { error, rows } : { rows, capped: rows.length >= ROW_CAP }) });
      }
    }
    if (answer == null) answer = 'I could not finish looking this up within the step limit.';
    const cited = [...new Set((answer.match(/\[([^\]]{1,200})\]/g) || []).flatMap((s) => s.slice(1, -1).split(/,\s*/)))];
    const citations = cited.filter((id) => seen.has(id)).map((id) => seen.get(id)); const unknown = cited.filter((id) => !seen.has(id));
    return { answer, citations, unverifiedCitations: unknown, grounded: queries.length > 0, queries, rows: rowsUsed, provider: c.provider, model: c.model, dataNotice: view(c).dataNotice };
  }
  return { get, put, test, ask, runTool, TOOLS };
}
module.exports = { createLogChat, checkUrl, TOOLS, ROW_CAP, TOTAL_CAP };
