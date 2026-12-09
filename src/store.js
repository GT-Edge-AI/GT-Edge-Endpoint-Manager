'use strict';
// Storage logic: ingest (normalize, redact, hash-chain, encrypt), search, verify, export, retention, API keys, devices.
const crypto = require('crypto');
const { GENESIS, canonical, sha256, recordHash, verifyRows } = require('./integrity');
const keys = require('./keys');

const LEVELS = ['trace', 'debug', 'info', 'warn', 'error', 'fatal'];
const TYPES = ['log', 'event', 'metric', 'system', 'admin', 'conversation'];
// Audit event kinds. api_call / network / usage are troubleshooting events (API calls and network activity, per-request usage).
const EVENT_KINDS = ['system', 'access', 'model_change', 'kill_switch', 'api_call', 'network', 'usage', 'web_resource_view'];
const API_KINDS = ['api_call', 'network'];
const KIND_ALIASES = { api: 'api_call', api_calls: 'api_call', http: 'api_call', request: 'api_call' };
const ROLES_WITH_CONTENT = ['admin', 'auditor'];
const MAX_MESSAGE = 16 * 1024;
const DAY = 864e5;

// Never keep secrets or chat content, even if a client sends them by mistake.
const SECRET_KEY = /(password|passwd|secret|api[_-]?key|apikey|authorization|cookie|private[_-]?key|license[_-]?key|token$|^token|prompt$|^prompt|^content$|^text$|reply$)/i;
function redact(v, depth = 0) {
  if (depth > 8) return '[depth limit]';
  if (Array.isArray(v)) return v.slice(0, 500).map((x) => redact(x, depth + 1));
  if (v && typeof v === 'object') {
    const out = {};
    for (const [k, x] of Object.entries(v)) {
      if (x === undefined) continue;
      if (SECRET_KEY.test(k) && !/tokens$/i.test(k)) { out[k] = '[redacted]'; continue; }
      out[k] = redact(x, depth + 1);
    }
    return out;
  }
  if (typeof v === 'string') { const t = scrub(v); return t.length > 4096 ? t.slice(0, 4096) + '…' : t; }
  if (typeof v === 'number') return Number.isFinite(v) ? v : null;
  return v;
}

// Secret-looking values inside free text (events, logs, messages): key=value pairs, bearer tokens, well-known token formats.
const SECRET_TEXT = [/\b(api[_-]?key|apikey|token|secret|password|passwd|authorization|license[_-]?key)(\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;]+)/gi, /\bBearer\s+[A-Za-z0-9._~+\/-]{12,}=*/g, /\b(?:gtobs_[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16})\b/g];
function scrub(t) { if (typeof t !== 'string') return t; let o = t.replace(SECRET_TEXT[0], '$1$2[redacted]'); o = o.replace(SECRET_TEXT[1], 'Bearer [redacted]').replace(SECRET_TEXT[2], '[redacted]'); return o; }
function parseTs(t, now) {
  if (t == null || t === '') return new Date(now).toISOString();
  const d = new Date(typeof t === 'number' ? t : String(t));
  if (isNaN(d)) throw new Error('invalid ts');
  if (d.getTime() > now + DAY) throw new Error('ts is more than a day in the future');
  if (d.getTime() < now - 10 * 365 * DAY) throw new Error('ts is more than 10 years old');
  return d.toISOString();
}
const str = (v, max = 200) => (v == null || v === '' ? null : String(v).slice(0, max));
const cleanId = (v) => { const s = str(v, 128); if (s && !/^[A-Za-z0-9._:@-]+$/.test(s)) throw new Error('id may only contain letters, digits and . _ : @ -'); return s; };

// Turn one incoming item into a record (before chaining). Throws on bad input. Returns { ignored: 'reason' } for items that are dropped on purpose.
function normalize(type, item, deviceId, now, ctx = {}) {
  const cfg = ctx.cfg || {};
  if (!item || typeof item !== 'object' || Array.isArray(item)) throw new Error('item must be an object');
  if (type === 'event' && item.type === 'event' && item.payload && typeof item.payload === 'object') item = { id: item.id, ...item.payload };   // sync envelope (Desktop syncmodel.js)
  const clientId = cleanId(item.id) || crypto.randomUUID();
  // "who" is always filled in: the signed-in user if the app sends one, otherwise the device itself
  const actor = str(item.actor || item.user || item.userId, 200) || `device:${deviceId}`;
  const base = { id: `${deviceId}:${type}:${clientId}`, device_id: deviceId, type, ts: parseTs(item.ts, now), level: null, kind: null, name: null, message: null, value: null, actor, model: null, provider: null, conversation_id: null };
  if (type === 'conversation') return normalizeConversation(base, item, clientId, ctx);
  if (type === 'log') {
    if (typeof item.message !== 'string' || !item.message) throw new Error('log.message is required');
    const level = String(item.level || 'info').toLowerCase();
    if (!LEVELS.includes(level)) throw new Error('log.level must be one of ' + LEVELS.join(', '));
    return { ...base, level, name: str(item.source, 120), message: scrub(item.message.slice(0, MAX_MESSAGE)), payload: redact({ id: clientId, attrs: item.attrs || undefined }) };
  }
  if (type === 'event') {
    let kind = str(item.kind, 60); if (!kind) throw new Error('event.kind is required');
    kind = KIND_ALIASES[kind] || kind;
    if (API_KINDS.includes(kind) && cfg.acceptApiCalls === false) return { ignored: 'api_calls' };
    if (kind === 'web_resource_view') return webView(base, item, clientId);
    if (!EVENT_KINDS.includes(kind)) throw new Error(`unsupported event kind "${kind}" (use ${EVENT_KINDS.join(', ')})`);
    const action = str(item.action || item.name, 120) || (API_KINDS.includes(kind) ? str([item.method, item.category].filter(Boolean).join(' '), 120) || 'call' : null);
    if (!['system', 'usage'].includes(kind) && !action) throw new Error(`${kind} events need an action`);
    const { id: _i, ts: _t, deviceId: _d, kind: _k, actor: _a, user: _u, userId: _ui, headers: _h, body: _b, requestBody: _rb, responseBody: _rs, ...rest } = item;
    // API calls: keep who called what, where and how it went; never headers, bodies or query strings (they carry tokens and prompts)
    if (API_KINDS.includes(kind)) for (const k of ['url', 'endpoint', 'path']) if (typeof rest[k] === 'string') rest[k] = stripQuery(rest[k]);
    const r = redact(rest);
    const model = kind === 'model_change' || kind === 'usage' ? str((item.model && item.model.id) || item.model || item.to, 200) : null;
    const provider = kind === 'model_change' ? str((item.model && item.model.provider) || item.provider, 100) : null;
    let message = str(item.message, 1000);
    if (!message) {
      if (kind === 'access') message = [actor, action, item.method && `via ${item.method}`, item.targetUser && `for ${item.targetUser}`, item.fromRole && item.toRole && `(${item.fromRole} to ${item.toRole})`, item.reason].filter(Boolean).join(' ');
      else if (kind === 'model_change') message = [action, model, item.from && `(was ${item.from})`, provider && `[${provider}]`].filter(Boolean).join(' ');
      else if (kind === 'kill_switch') message = `Kill switch ${action}${item.scope ? ' (' + item.scope + ')' : ''}${item.reason ? ': ' + String(item.reason).slice(0, 300) : ''}${actor ? ' by ' + actor : ''}`;
      else if (API_KINDS.includes(kind)) message = [[item.method, rest.url || rest.endpoint || (item.host ? item.host + (rest.path || '') : '')].filter(Boolean).join(' ') || action, item.status != null && `-> ${item.status}`, (item.durationMs ?? item.ms) != null && `${item.durationMs ?? item.ms} ms`].filter(Boolean).join(' ');
      else if (kind === 'usage') message = [item.engine, item.model, item.totalTokens != null ? `${item.totalTokens} tokens` : null, item.ok === false ? 'failed' : null].filter(Boolean).join(' ') || 'usage';
      else if (kind === 'system' && action === 'country_mode_change') { const m = (v) => (v && typeof v === 'object' ? [v.mode, v.country && `(${v.country})`].filter(Boolean).join(' ') : str(v, 40)) || '?'; message = `Country mode ${m(item.from)} to ${m(item.to)}${actor ? ' by ' + actor : ''}${item.reason ? ' [' + str(item.reason, 40) + ']' : ''}`; }
      else message = action;
    }
    return { ...base, kind, name: action, model, provider, message: scrub(message) || null, payload: { id: clientId, ...r } };
  }
  if (type === 'metric') {
    if (cfg.acceptMetrics === false) return { ignored: 'metrics' };
    const name = str(item.name, 120); if (!name) throw new Error('metric.name is required');
    const value = Number(item.value); if (!Number.isFinite(value)) throw new Error('metric.value must be a number');
    return { ...base, name, value, payload: redact({ id: clientId, unit: str(item.unit, 20) || undefined, labels: item.labels || undefined }) };
  }
  if (type === 'system') {
    const { id: _i, ts: _t, ...rest } = item;
    return { ...base, name: 'system', message: systemSummary(rest), payload: { id: clientId, ...redact(rest) } };
  }
  throw new Error('unknown type ' + type);
}

// 0.6.7: a web page the Desktop opened (WEB_VIEW_EVENT.md). Metadata only: title, URL (secret-looking query values masked), site host, user. Never page content.
const SECRET_PARAM = /^(token|access_token|id_token|refresh_token|key|api[-_]?key|apikey|password|passwd|pwd|secret|auth|authorization|session|sessionid|sid|sig|signature|code|jwt)$/i;
function cleanUrl(u) {
  let x; try { x = new URL(String(u)); } catch (_) { throw new Error('web_resource_view.url must be a full http or https URL'); }
  if (!['http:', 'https:'].includes(x.protocol)) throw new Error('web_resource_view.url must be http or https');
  x.username = ''; x.password = '';
  for (const k of [...x.searchParams.keys()]) if (SECRET_PARAM.test(k)) x.searchParams.set(k, '[redacted]');
  return x;
}
function webView(base, item, clientId) {
  const u = cleanUrl(item.url); const host = (str(item.host, 255) || u.hostname).toLowerCase();
  const url = u.toString().slice(0, 2000); const title = str(item.title, 300);
  let referrer; if (item.referrer) { try { referrer = cleanUrl(item.referrer).toString().slice(0, 2000); } catch (_) { referrer = undefined; } }
  const payload = { id: clientId, url, title: title || undefined, host, source: str(item.source, 40) || undefined, referrer, sessionId: str(item.sessionId, 64) || undefined, chatId: str(item.chatId, 64) || undefined, agentId: str(item.agentId, 64) || undefined, status: Number.isInteger(item.status) ? item.status : undefined, ok: item.ok === false ? false : undefined };
  return { ...base, kind: 'web_resource_view', name: host, message: title || url, payload: JSON.parse(JSON.stringify(payload)) };
}
// One prompt + response turn, with the model and provider that produced it.
function normalizeConversation(base, item, clientId, ctx) {
  const cfg = ctx.cfg || {}; const redactor = ctx.redactor || { enabled: false, apply: (t) => ({ text: t, counts: null }) };
  const m = item.model && typeof item.model === 'object' ? item.model : { id: item.model };
  const modelId = str(m.id || m.name, 200); if (!modelId) throw new Error('conversation.model.id is required (the model used for this turn)');
  const provider = str(m.provider || item.provider || m.engine || item.engine, 100) || 'unknown';
  const conv = cleanId(item.conversationId || item.conversation_id || item.chatId || item.sessionId) || `${base.device_id}:${clientId}`;
  // prompt: a string, or a list of {role, content} messages (system / user / assistant history)
  // Accepted names for the text: prompt / userPrompt / user_prompt (a string or a list of {role, content}) and response / modelResponse / model_response / reply
  const promptIn = [item.prompt, item.userPrompt, item.user_prompt].find((v) => v != null);
  const responseIn = [item.response, item.modelResponse, item.model_response, item.reply].find((v) => v != null);
  item = { ...item, prompt: promptIn, response: responseIn };
  let messages;
  if (typeof item.prompt === 'string') messages = [{ role: 'user', content: item.prompt }];
  else if (Array.isArray(item.prompt)) messages = item.prompt.slice(-200).map((x) => ({ role: str(x && x.role, 20) || 'user', content: String((x && (x.content != null ? x.content : x.text)) ?? '') }));
  else if (Array.isArray(item.messages)) messages = item.messages.slice(-200).map((x) => ({ role: str(x && x.role, 20) || 'user', content: String((x && (x.content != null ? x.content : x.text)) ?? '') }));
  else messages = [];
  const response = item.response == null ? null : String(item.response);
  if (!messages.length && response == null) throw new Error('conversation turn needs a prompt and/or a response');
  const max = cfg.maxContentBytes || 262144; let truncated = false; const counts = {};
  const cap = (t) => { if (t.length > max) { truncated = true; return t.slice(0, max); } return t; };
  const red = (t) => { const r = redactor.apply(t); if (r.counts) for (const [k, v] of Object.entries(r.counts)) counts[k] = (counts[k] || 0) + v; return r.text; };
  // fingerprints cover exactly what the Desktop app sent, so a reviewer can later prove a given text was (or was not) the one captured
  const promptSha256 = sha256(canonical(messages)); const responseSha256 = response == null ? null : sha256(response);
  const keep = cfg.captureContent !== false;
  const data = {
    id: clientId, turn: Number.isInteger(item.turn) ? item.turn : undefined, user: base.actor || undefined,
    model: { id: modelId, provider, engine: str(m.engine || item.engine, 40) || undefined, version: str(m.version, 60) || undefined, quantization: str(m.quantization, 40) || undefined, digest: str(m.digest, 100) || undefined },
    contentCaptured: keep, promptSha256, responseSha256, promptChars: messages.reduce((n, x) => n + x.content.length, 0), responseChars: response == null ? 0 : response.length,
    promptTokens: numOr(item.promptTokens), completionTokens: numOr(item.completionTokens), totalTokens: numOr(item.totalTokens, numOr(item.promptTokens, 0) + numOr(item.completionTokens, 0)),
    ttftMs: numOr(item.ttftMs), totalMs: numOr(item.totalMs), finishReason: str(item.finishReason, 40) || undefined, ok: item.ok !== false, error: item.error ? String(item.error).slice(0, 300) : undefined,
    feature: str(item.feature, 40) || undefined,
    requestId: str(item.requestId, 64) || undefined, chatId: str(item.chatId, 64) || undefined, agentId: str(item.agentId, 64) || undefined, sessionId: str(item.sessionId, 64) || undefined,
  };
  if (keep) {
    data.messages = messages.map((x) => ({ role: x.role, content: red(cap(x.content)) }));
    if (response != null) data.response = red(cap(response));
    if (truncated) data.truncated = true;
    if (Object.keys(counts).length) data.redactions = counts;
    data.redactionMode = redactor.enabled ? redactor.mode : 'off';
  }
  const message = `${modelId} (${provider}) · ${data.totalTokens || 0} tokens${data.ok ? '' : ' · failed'}`;
  return { ...base, kind: 'turn', name: modelId, model: modelId, provider, conversation_id: conv, message, payload: JSON.parse(JSON.stringify(data)) };
}
function stripQuery(u) { const i = u.search(/[?#]/); return i < 0 ? u : u.slice(0, i) + (u[i] === '?' ? '?[stripped]' : ''); }
const numOr = (x, d) => (typeof x === 'number' && isFinite(x) && x >= 0 ? Math.round(x * 10) / 10 : d);
// 0.6.7: host inventory and telemetry (HOST_TELEMETRY_CONTRACT.md). Only reported values are kept, with limits; nothing is filled in.
const pos = (v) => (v == null || v === '' || !Number.isFinite(Number(v)) || Number(v) < 0 ? undefined : Number(v));
const pct = (v) => { const n = pos(v); return n === undefined || n > 100 ? undefined : Math.round(n * 10) / 10; };
const temp = (v) => { if (v == null || v === '' || !Number.isFinite(Number(v))) return undefined; const n = Number(v); return n < -40 || n > 150 ? undefined : Math.round(n * 10) / 10; };
const tsOf = (t, now) => (t && !Number.isNaN(Date.parse(t)) ? new Date(t).toISOString() : new Date(now).toISOString());
const clean = (o) => JSON.parse(JSON.stringify(o));
function inventoryFrom(body, now) {
  const i = [body.host_inventory, body.hostInventory, body.inventory].find((v) => v && typeof v === 'object' && !Array.isArray(v)); if (!i) return null;
  const o = clean({ ts: tsOf(i.ts, now), make: str(i.make || i.manufacturer, 200) || undefined, model: str(i.model, 200) || undefined, modelId: str(i.modelId, 200) || undefined, serial: str(i.serial || i.serialNumber, 200) || undefined,
    cpuModel: str(i.cpuModel, 200) || undefined, cpuCores: pos(i.cpuCores), memoryTotalBytes: pos(i.memoryTotalBytes), os: str(i.os, 200) || undefined, arch: str(i.arch, 40) || undefined,
    gpus: Array.isArray(i.gpus) ? i.gpus.slice(0, 16).map((g) => ({ name: str(g && g.name, 200) || undefined, memoryBytes: pos(g && g.memoryBytes) })) : undefined });
  return Object.keys(o).length > 1 ? o : null;
}
function telemetryFrom(body, now) {
  const t = [body.telemetry, body.hostTelemetry, body.host_telemetry].find((v) => v && typeof v === 'object' && !Array.isArray(v)); if (!t) return null;
  const o = clean({ ts: tsOf(t.ts, now),
    cpu: t.cpu ? { usagePercent: pct(t.cpu.usagePercent ?? t.cpu.usage) } : undefined,
    memory: t.memory ? { totalBytes: pos(t.memory.totalBytes ?? t.memory.total), usedBytes: pos(t.memory.usedBytes ?? t.memory.used) } : undefined,
    disks: Array.isArray(t.disks) ? t.disks.slice(0, 50).map((d) => ({ path: str(d && (d.path || d.mount), 200) || undefined, totalBytes: pos(d && (d.totalBytes ?? d.total)), usedBytes: pos(d && (d.usedBytes ?? d.used ?? (d.total != null && d.free != null ? d.total - d.free : undefined))) })) : undefined,
    temperatures: Array.isArray(t.temperatures) ? t.temperatures.slice(0, 64).map((x) => ({ label: str(x && x.label, 200) || undefined, celsius: temp(x && (x.celsius ?? x.c)) })).filter((x) => x.celsius !== undefined) : undefined,
    gpus: Array.isArray(t.gpus) ? t.gpus.slice(0, 16).map((g) => ({ name: str(g && g.name, 200) || undefined, usagePercent: pct(g && g.usagePercent), temperatureC: temp(g && g.temperatureC) })) : undefined });
  return Object.keys(o).length > 1 ? o : null;
}
// 0.6.6: the offline backlog a Desktop reports (docs/PROTOCOL.md, HOST_TELEMETRY_CONTRACT.md). Only what was reported is kept; nothing is estimated.
function backlogFrom(body, dev, now) {
  const src = [dev && dev.backlog, body && body.telemetry && body.telemetry.backlog, body && body.backlog].find((v) => v && typeof v === 'object'); if (!src) return null;
  const pick = (...k) => { for (const n of k) if (src[n] != null) return src[n]; return undefined; };
  const num = (v) => (v == null || v === '' || !Number.isFinite(Number(v)) || Number(v) < 0 ? undefined : Number(v));
  const count = num(pick('count', 'backlog_count', 'backlogCount')); if (count === undefined) return null;
  const rate = num(pick('drainRateEps', 'drain_rate_eps')); const growing = pick('growing') === true || pick('growing') === 'true';
  const etaRaw = pick('etaSeconds', 'backlog_eta_seconds', 'backlogEtaSeconds'); const eta = growing ? null : (num(etaRaw) === undefined ? null : Math.round(num(etaRaw)));
  const t = pick('ts'); const ts = t && !Number.isNaN(Date.parse(t)) ? new Date(t).toISOString() : new Date(now).toISOString();
  return { ts, count: Math.round(count), drainRateEps: rate === undefined ? null : Math.round(rate * 100) / 100, etaSeconds: count === 0 ? null : eta, growing: count === 0 ? false : growing, receivedAt: new Date(now).toISOString() };
}
function systemSummary(s) {
  const parts = [];
  if (s.os) parts.push([s.os.name || s.os.platform, s.os.version || s.os.release].filter(Boolean).join(' '));
  if (s.cpu && s.cpu.usage != null) parts.push(`CPU ${Math.round(s.cpu.usage)}%`);
  if (s.memory && s.memory.total) parts.push(`RAM ${Math.round((s.memory.used / s.memory.total) * 100)}%`);
  if (Array.isArray(s.gpus) && s.gpus.length) parts.push(`${s.gpus.length} GPU`);
  if (s.engines) parts.push(Object.entries(s.engines).map(([k, v]) => `${k} ${v && v.running ? 'up' : 'down'}`).join(', '));
  return parts.filter(Boolean).join(' · ').slice(0, 500) || null;
}

function createStore(db, cipher, cfg, redactor) {
  const enc = (v) => cipher.encrypt(v);
  const dec = (v) => cipher.decrypt(v);
  const msgStore = (m) => (m == null ? null : cfg.searchableMessages ? m : enc(m));

  // Append records to the chain in one transaction. Returns { inserted, duplicates }.
  async function append(recs, receivedAt = new Date().toISOString()) {
    if (!recs.length) return { inserted: 0, duplicates: 0, rows: [] };
    return db.tx(async (t) => {
      const seen = new Set(); const uniq = [];
      for (const r of recs) if (!seen.has(r.id)) { seen.add(r.id); uniq.push(r); }
      const existing = new Set((await t.all('SELECT id FROM records WHERE id = ANY($1)', [uniq.map((r) => r.id)])).map((x) => x.id));
      const fresh = uniq.filter((r) => !existing.has(r.id));
      const head = await t.get('SELECT seq, hash FROM chain_head WHERE id = 1 FOR UPDATE');
      let seq = head.seq; let prev = head.hash; const rows = [];
      for (const r of fresh) {
        seq += 1;
        const row = { seq, id: r.id, device_id: r.device_id, type: r.type, ts: r.ts, received_at: receivedAt, level: r.level, kind: r.kind, name: r.name, message: r.message, value: r.value, data: canonical(r.payload || {}), prev_hash: prev, actor: r.actor || null, model: r.model || null, provider: r.provider || null, conversation_id: r.conversation_id || null, hv: 2 };
        row.hash = recordHash(prev, row); prev = row.hash; rows.push(row);
      }
      for (let i = 0; i < rows.length; i += 400) {
        const chunk = rows.slice(i, i + 400); const vals = []; const ph = [];
        chunk.forEach((r, j) => {
          const b = j * 19;
          ph.push(`(${Array.from({ length: 19 }, (_, k) => '$' + (b + k + 1)).join(',')})`);
          vals.push(r.seq, r.id, r.device_id, r.type, r.ts, r.received_at, r.level, r.kind, r.name, msgStore(r.message), r.value, enc(r.data), r.prev_hash, r.hash, r.actor, r.model, r.provider, r.conversation_id, r.hv);
        });
        await t.run(`INSERT INTO records (seq,id,device_id,type,ts,received_at,level,kind,name,message,value,data,prev_hash,hash,actor,model,provider,conversation_id,hv) VALUES ${ph.join(',')}`, vals);
      }
      if (rows.length) await t.run('UPDATE chain_head SET seq = $1, hash = $2 WHERE id = 1', [seq, prev]);
      return { inserted: rows.length, duplicates: recs.length - rows.length, rows };
    });
  }

  async function audit(action, actor, detail = {}, message) {
    const now = Date.now();
    const rec = { id: `server:admin:${crypto.randomUUID()}`, device_id: 'server', type: 'admin', ts: new Date(now).toISOString(), level: null, kind: action, name: actor && actor.subject ? String(actor.subject).slice(0, 120) : 'system', actor: actor && actor.subject ? String(actor.subject).slice(0, 200) : 'system', message: message || action, value: null,
      payload: redact({ actor: actor ? { subject: actor.subject, method: actor.method, role: actor.role, ip: actor.ip } : { subject: 'system' }, ...detail }) };
    await append([rec]);
  }

  // ---------- ingest ----------
  async function ingest(key, body, ip) {
    const now = Date.now();
    if (!body || typeof body !== 'object' || Array.isArray(body)) throw httpErr(400, 'body must be a JSON object');
    if (body.schema != null && ![1, 2].includes(Number(body.schema))) throw httpErr(400, 'unsupported schema version (this server speaks schema 2; schema 1 bodies are still accepted)');
    const dev = body.device || {};
    const deviceId = cleanId(dev.id || body.deviceId);
    if (!deviceId) throw httpErr(400, 'device.id is required');
    if (key.device_id && key.device_id !== deviceId) throw httpErr(403, 'this API key belongs to another device');
    const lists = { conversation: body.conversations, event: body.events, log: body.logs, metric: body.metrics, system: body.system == null ? [] : Array.isArray(body.system) ? body.system : [body.system] };
    let total = 0; for (const k of Object.keys(lists)) { if (lists[k] == null) lists[k] = []; if (!Array.isArray(lists[k])) throw httpErr(400, `${k}s must be an array`); total += lists[k].length; }
    if (total > cfg.maxBatchItems) throw httpErr(413, `too many items in one request (max ${cfg.maxBatchItems})`);
    const recs = []; const rejected = []; const ignored = {}; const accepted = { conversations: 0, events: 0, logs: 0, metrics: 0, system: 0 };
    for (const [listType, items] of Object.entries(lists)) items.forEach((it, index) => {
      // Desktop 4.3.43 sends conversation turns inside "events" with kind "conversation"; they are filed as conversations
      const type = listType === 'event' && it && it.kind === 'conversation' ? 'conversation' : listType;
      try {
        if (type === 'log' && !cfg.acceptLogs) { ignored.logs = (ignored.logs || 0) + 1; return; }
        const r = normalize(type, it, deviceId, now, { cfg, redactor });
        if (r.ignored) { ignored[r.ignored] = (ignored[r.ignored] || 0) + 1; return; }
        recs.push(r); accepted[type === 'system' ? 'system' : type + 's']++;
      }
      catch (e) { rejected.push({ type: listType, index, error: e.message }); }
    });
    // 0.6.7 EU mode (EU_MODE_CONTRACT.md): a host that switched to EU mode is not stored by an Endpoint Manager locked to a non-EU deployment.
    // The one exception is the country-mode change itself: the change to EU is stored (and nothing else), and a change back out of EU mode is accepted and clears the mark.
    const modeOf = (r) => { const p = r.payload || {}; const o = (v) => (v && typeof v === 'object' ? str(v.mode, 20) : str(v, 20)); return { from: o(p.from), to: o(p.to) }; };
    const modeEvents = recs.filter((r) => r.type === 'event' && r.kind === 'system' && r.name === 'country_mode_change').sort((a, b) => a.ts.localeCompare(b.ts));
    const lastTo = modeEvents.length ? modeEvents[modeEvents.length - 1] && modeOf(modeEvents[modeEvents.length - 1]).to : null;
    const devMode = str(dev.mode, 20); const devCountry = str(dev.country, 8);
    let lockMode = null; try { const l = await db.get('SELECT mode FROM deployment_lock WHERE id = 1'); lockMode = l ? l.mode : null; } catch (_) { lockMode = null; }
    const nonEuEm = !!lockMode && lockMode !== 'eu';
    let euReject = null;
    if (nonEuEm) {
      const prior = await db.get('SELECT moved_to_eu_at FROM devices WHERE id = $1', [deviceId]);
      const marked = !!(prior && prior.moved_to_eu_at);
      const backOut = lastTo && lastTo !== 'eu';
      const goesEu = lastTo ? lastTo === 'eu' : devMode === 'eu';
      if (marked && !backOut) {
        await db.run('UPDATE devices SET eu_rejected = eu_rejected + 1, eu_last_rejected_at = now() WHERE id = $1', [deviceId]);
        throw Object.assign(httpErr(409, 'This host is in EU mode. Send to an EU Endpoint Manager.'), { extra: { code: 'host_moved_to_eu' } });
      }
      if (!marked && goesEu) { const keep = modeEvents.filter((r) => modeOf(r).to === 'eu'); recs.length = 0; recs.push(...keep); euReject = 'mark'; }
      if (marked && backOut) euReject = 'clear';
    }
    // bind key to device on first use + upsert device row
    const app = dev.app || {};
    const lastSystem = recs.filter((r) => r.type === 'system').sort((a, b) => a.ts.localeCompare(b.ts)).pop();
    const backlog = backlogFrom(body, dev, now); const inventory = inventoryFrom(body, now); const telemetry = telemetryFrom(body, now);
    const before = await db.get('SELECT last_ip, wan_ip_reported FROM devices WHERE id = $1', [deviceId]);
    await db.tx(async (t) => {
      if (!key.device_id) {
        const taken = await t.get('SELECT key_id FROM devices WHERE id = $1', [deviceId]);
        const other = taken && taken.key_id && taken.key_id !== key.id ? await t.get('SELECT id FROM api_keys WHERE id = $1 AND revoked_at IS NULL', [taken.key_id]) : null;
        if (other) throw httpErr(403, 'this device already has an active API key; revoke it first or use that key');
        const r = await t.run('UPDATE api_keys SET device_id = $1 WHERE id = $2 AND device_id IS NULL', [deviceId, key.id]);
        if (!r.changes) { const k2 = await t.get('SELECT device_id FROM api_keys WHERE id = $1', [key.id]); if (k2.device_id !== deviceId) throw httpErr(403, 'this API key belongs to another device'); }
        key.device_id = deviceId;
      }
      await t.run(`INSERT INTO devices (id, key_id, name, hostname, platform, arch, os, app_name, app_version, edition, last_ip, system, backlog, inventory, telemetry)
                   VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
                   ON CONFLICT (id) DO UPDATE SET key_id = EXCLUDED.key_id, name = COALESCE(EXCLUDED.name, devices.name), hostname = COALESCE(EXCLUDED.hostname, devices.hostname),
                     platform = COALESCE(EXCLUDED.platform, devices.platform), arch = COALESCE(EXCLUDED.arch, devices.arch), os = COALESCE(EXCLUDED.os, devices.os),
                     app_name = COALESCE(EXCLUDED.app_name, devices.app_name), app_version = COALESCE(EXCLUDED.app_version, devices.app_version), edition = COALESCE(EXCLUDED.edition, devices.edition),
                     last_seen = now(), last_ip = EXCLUDED.last_ip, system = COALESCE(EXCLUDED.system, devices.system), backlog = COALESCE(EXCLUDED.backlog, devices.backlog), inventory = COALESCE(EXCLUDED.inventory, devices.inventory), telemetry = COALESCE(EXCLUDED.telemetry, devices.telemetry)`,
        [deviceId, key.id, str(dev.name, 120), str(dev.hostname, 255), str(dev.platform, 40), str(dev.arch, 40), str(dev.os, 120), str(app.name, 80), str(app.version, 40), str(app.edition, 40), ip,
          lastSystem ? enc(JSON.stringify({ ts: lastSystem.ts, ...lastSystem.payload })) : null, backlog ? JSON.stringify(backlog) : null, inventory ? enc(JSON.stringify(inventory)) : null, telemetry ? JSON.stringify(telemetry) : null]);
      await t.run('UPDATE api_keys SET last_used_at = now(), last_ip = $1 WHERE id = $2', [ip, key.id]);
      // 0.6.7: WAN IP as seen by this server and as reported by the host, with a history row on every change
      const wan = typeof dev.wanIp === 'string' && require('net').isIP(dev.wanIp.trim()) ? dev.wanIp.trim() : null;
      const hist = async (source, cur, prev) => { if (!cur || cur === prev) return; await t.run('INSERT INTO device_ip_history (device_id, source, ip, prev_ip) VALUES ($1,$2,$3,$4)', [deviceId, source, cur, prev || null]);
        await t.run('DELETE FROM device_ip_history WHERE device_id = $1 AND source = $2 AND id NOT IN (SELECT id FROM device_ip_history WHERE device_id = $1 AND source = $2 ORDER BY ts DESC, id DESC LIMIT 500)', [deviceId, source]); };
      await hist('em', ip, before ? before.last_ip : null);
      if (wan) { await hist('host', wan, before ? before.wan_ip_reported : null); await t.run('UPDATE devices SET wan_ip_reported = $1, wan_ip_source = $2 WHERE id = $3', [wan, str(dev.wanIpSource, 20), deviceId]); }
      const modeNow = lastTo || devMode; if (modeNow || devCountry) await t.run('UPDATE devices SET data_mode = COALESCE($1, data_mode), data_country = COALESCE($2, data_country) WHERE id = $3', [modeNow, devCountry, deviceId]);
      if (euReject === 'mark') await t.run('UPDATE devices SET moved_to_eu_at = now(), eu_rejected = eu_rejected + 1, eu_last_rejected_at = now() WHERE id = $1', [deviceId]);
      if (euReject === 'clear') await t.run('UPDATE devices SET moved_to_eu_at = NULL WHERE id = $1', [deviceId]);
    });
    const res = await append(recs);
    if (euReject === 'mark') throw Object.assign(httpErr(409, 'This host is in EU mode. Send to an EU Endpoint Manager.'), { extra: { code: 'host_moved_to_eu', stored: res.inserted, duplicates: res.duplicates, note: 'only the country-mode change was stored' } });
    accepted.hostInventory = inventory ? 1 : 0; accepted.telemetry = telemetry ? 1 : 0;
    return { ok: true, accepted, stored: res.inserted, duplicates: res.duplicates, rejected, ignored, chainHead: res.rows.length ? { seq: res.rows[res.rows.length - 1].seq } : undefined };
  }

  // ---------- API keys ----------
  async function findKey(plain) {
    if (!keys.looksLikeKey(plain)) return null;
    const k = await db.get('SELECT id, name, device_id, revoked_at FROM api_keys WHERE hash = $1', [keys.hashKey(plain)]);
    return k && !k.revoked_at ? k : null;
  }
  async function createKey({ name, deviceId, note }, actor, rotatedFrom) {
    name = str(name, 120); if (!name) throw httpErr(400, 'name is required (for example the person or computer this key is for)');
    const plain = keys.newKey(); const id = keys.newId();
    await db.run('INSERT INTO api_keys (id, name, prefix, hash, device_id, note, rotated_from) VALUES ($1,$2,$3,$4,$5,$6,$7)', [id, name, keys.displayPrefix(plain), keys.hashKey(plain), cleanId(deviceId), str(note, 500), rotatedFrom || null]);
    await audit(rotatedFrom ? 'api_key.rotate' : 'api_key.create', actor, { keyId: id, name, deviceId: deviceId || null, rotatedFrom: rotatedFrom || null }, `${rotatedFrom ? 'Rotated' : 'Issued'} API key "${name}"`);
    return { id, name, key: plain, prefix: keys.displayPrefix(plain), deviceId: deviceId || null, endpoint: cfg.publicUrl + '/v1/ingest', publicUrl: cfg.publicUrl, shownOnce: true };
  }
  async function listKeys() {
    return db.all(`SELECT k.id, k.name, k.prefix, k.device_id, k.note, k.created_at, k.last_used_at, k.last_ip, k.revoked_at, k.rotated_from, k.rotated_to, d.name AS device_name, d.hostname, k.profile_id, k.profile_version_seen, k.profile_seen_at, p.name AS profile_name, p.version AS profile_version
                   FROM api_keys k LEFT JOIN devices d ON d.id = k.device_id LEFT JOIN endpoint_profiles p ON p.id = k.profile_id ORDER BY k.revoked_at IS NOT NULL, k.created_at DESC`);
  }
  async function revokeKey(id, actor, reason) {
    const k = await db.get('SELECT id, name, revoked_at FROM api_keys WHERE id = $1', [id]); if (!k) throw httpErr(404, 'no such key');
    if (k.revoked_at) return { ok: true, alreadyRevoked: true };
    await db.run('UPDATE api_keys SET revoked_at = now() WHERE id = $1', [id]);
    await audit('api_key.revoke', actor, { keyId: id, name: k.name, reason: str(reason, 300) }, `Revoked API key "${k.name}"`);
    return { ok: true };
  }
  async function renameKey(id, name, actor) {
    name = str(name, 120); if (!name) throw httpErr(400, 'name is required');
    const k = await db.get('SELECT name FROM api_keys WHERE id = $1', [id]); if (!k) throw httpErr(404, 'no such key');
    await db.run('UPDATE api_keys SET name = $1 WHERE id = $2', [name, id]);
    await audit('api_key.rename', actor, { keyId: id, from: k.name, to: name }, `Renamed API key "${k.name}" to "${name}"`);
    return { ok: true };
  }
  // Rotate: new key for the same device, old key revoked at once.
  async function rotateKey(id, actor) {
    const k = await db.get('SELECT id, name, device_id, note, revoked_at, profile_id FROM api_keys WHERE id = $1', [id]); if (!k) throw httpErr(404, 'no such key');
    if (k.revoked_at) throw httpErr(409, 'key is already revoked; issue a new one instead');
    await db.run('UPDATE api_keys SET revoked_at = now() WHERE id = $1', [id]);
    const fresh = await createKey({ name: k.name, deviceId: k.device_id, note: k.note }, actor, id);
    await db.run('UPDATE api_keys SET rotated_to = $1 WHERE id = $2', [fresh.id, id]);
    if (k.profile_id) await db.run('UPDATE api_keys SET profile_id = $1 WHERE id = $2', [k.profile_id, fresh.id]);   // 0.6.5: the profile stays with the device
    await db.run('UPDATE api_keys SET license_period = (SELECT license_period FROM api_keys WHERE id = $2) WHERE id = $1', [fresh.id, id]).catch(() => {});   // 0.6.7.4: the license period stays with the device
    if (k.device_id) await db.run('UPDATE devices SET key_id = $1 WHERE id = $2', [fresh.id, k.device_id]);
    return fresh;
  }

  // ---------- reads ----------
  const out = (r) => {
    const o = { ...r, message: dec(r.message) };
    try { o.data = JSON.parse(dec(r.data)); } catch (_) { o.data = null; }
    return o;
  };
  // What a role may see: security staff get metadata, model, tokens and fingerprints of conversations, but not the text.
  const canSeeContent = (role) => ROLES_WITH_CONTENT.includes(role);
  function view(rec, role) {
    if (rec.type !== 'conversation' || canSeeContent(role) || !rec.data) return rec;
    const { messages, response, ...rest } = rec.data;
    return { ...rec, data: { ...rest, contentHidden: true } };
  }
  function where(f) {
    const w = []; const p = [];
    const add = (sql, v) => { p.push(v); w.push(sql.replace('?', '$' + p.length)); };
    if (f.type) { const types = String(f.type).split(',').filter((t) => TYPES.includes(t)); if (types.length) add('type = ANY(?)', types); }
    if (f.device) add('device_id = ?', String(f.device));
    if (f.level) add('level = ANY(?)', String(f.level).split(','));
    if (f.minLevel && LEVELS.includes(f.minLevel)) add('level = ANY(?)', LEVELS.slice(LEVELS.indexOf(f.minLevel)));
    if (f.kind) add('kind = ANY(?)', String(f.kind).split(','));
    if (f.actor) add('actor = ?', String(f.actor));
    if (f.model) add('model = ?', String(f.model));
    if (f.provider) add('provider = ?', String(f.provider));
    if (f.conversationId) add('conversation_id = ?', String(f.conversationId));
    if (f.name) add('name = ?', String(f.name));
    if (f.since) add('ts >= ?', new Date(f.since).toISOString());
    if (f.until) add('ts < ?', new Date(f.until).toISOString());
    if (f.beforeSeq) add('seq < ?', Number(f.beforeSeq));
    if (f.afterSeq) add('seq > ?', Number(f.afterSeq));
    if (f.q) add(`to_tsvector('simple', coalesce(message,'') || ' ' || coalesce(name,'') || ' ' || coalesce(kind,'')) @@ websearch_to_tsquery('simple', ?)`, String(f.q));
    return { sql: w.length ? 'WHERE ' + w.join(' AND ') : '', params: p };
  }
  // ---------- one query layer over local storage (recent) and the archive in object storage (older) ----------
  // Local storage always holds a contiguous, newest range of the chain. Archived records are those below the oldest local
  // seq; they are read from the Iceberg table through the embedded DuckDB. Results are merged by seq and de-duplicated,
  // so callers (and users) never need to know where a record lives.
  let archive = null;
  function setArchive(a) { archive = a; }
  let forwardGuard = null;
  function setForwardGuard(fn) { forwardGuard = fn; }
  const archiveOn = () => !!(archive && archive.configured());
  function lakeWhere(f, below) {
    const L = archive.lit; const w = [`seq < ${Number(below)}`];
    const list = (v) => String(v).split(',').map((x) => L(x)).join(',');
    if (f.type) { const types = String(f.type).split(',').filter((t) => TYPES.includes(t)); if (types.length) w.push(`type IN (${types.map(L).join(',')})`); }
    if (f.device) w.push(`device_id = ${L(f.device)}`);
    if (f.level) w.push(`level IN (${list(f.level)})`);
    if (f.minLevel && LEVELS.includes(f.minLevel)) w.push(`level IN (${LEVELS.slice(LEVELS.indexOf(f.minLevel)).map(L).join(',')})`);
    if (f.kind) w.push(`kind IN (${list(f.kind)})`);
    for (const [k, col] of [['actor', 'actor'], ['model', 'model'], ['provider', 'provider'], ['conversationId', 'conversation_id'], ['name', 'name']]) if (f[k]) w.push(`${col} = ${L(f[k])}`);
    if (f.since) w.push(`ts >= ${L(new Date(f.since).toISOString())}::TIMESTAMPTZ`);
    if (f.until) w.push(`ts < ${L(new Date(f.until).toISOString())}::TIMESTAMPTZ`);
    if (f.beforeSeq) w.push(`seq < ${Number(f.beforeSeq)}`);
    if (f.afterSeq) w.push(`seq > ${Number(f.afterSeq)}`);
    if (f.q) for (const term of String(f.q).split(/\s+/).filter(Boolean).slice(0, 8)) w.push(`(coalesce(message,'') || ' ' || coalesce(name,'') || ' ' || coalesce(kind,'')) ILIKE ${L('%' + term.replace(/[%_\\]/g, (c) => '\\' + c) + '%')} ESCAPE '\\'`);
    return 'WHERE ' + w.join(' AND ');
  }
  const fromLake = (x) => { let data = null; try { data = JSON.parse(x.data); } catch (_) {} const o = { seq: Number(x.seq), id: x.id, device_id: x.device_id, type: x.type, ts: x.ts, received_at: x.received_at, level: x.level, kind: x.kind, name: x.name, message: x.message, value: x.value == null ? null : Number(x.value), data, prev_hash: x.prev_hash, hash: x.hash, actor: x.actor, model: x.model, provider: x.provider, conversation_id: x.conversation_id, hv: x.hv == null ? 1 : Number(x.hv) }; Object.defineProperty(o, '_raw', { value: x.data, enumerable: false }); return o; };
  async function archived(f, limit, order = 'DESC', extraWhere = '') {
    if (!archiveOn() || limit <= 0) return [];
    const { below } = await archive.archiveBoundary();
    if (f.beforeSeq && Number(f.beforeSeq) <= 1) return [];
    const types = f.type ? String(f.type).split(',').filter((t) => TYPES.includes(t)) : null;
    const rows = await archive.scan({ where: lakeWhere(f, below) + extraWhere, order, limit: Number(limit), below, types, since: f.since, until: f.until, cols: 'seq,id,device_id,type,ts,received_at,level,kind,name,message,value,data,prev_hash,hash,actor,model,provider,conversation_id,hv' });
    return rows.map(fromLake);
  }
  const mergeDesc = (a, b) => { const seen = new Set(a.map((r) => Number(r.seq))); return [...a, ...b.filter((r) => !seen.has(Number(r.seq)))]; };

  async function search(f = {}, role = 'admin') {
    const limit = Math.min(Math.max(Number(f.limit) || 100, 1), 1000);
    const { sql, params } = where(f);
    const local = (await db.all(`SELECT * FROM records ${sql} ORDER BY seq DESC LIMIT ${limit}`, params)).map(out);
    const rows = local.length < limit ? mergeDesc(local, await archived(f, limit - local.length)) : local;
    return { records: rows.map((r) => view(r, role)), nextBeforeSeq: rows.length === limit ? Number(rows[rows.length - 1].seq) : null };
  }
  // Conversation turns. Text search (q) decrypts and scans the matching window (newest first, up to scanCap turns),
  // because conversation text is never stored in a searchable plain column.
  async function conversations(f = {}, role = 'admin') {
    const limit = Math.min(Math.max(Number(f.limit) || 50, 1), 500); const scanCap = 20000;
    const { q, ...rest } = f; const { sql, params } = where({ ...rest, type: 'conversation' });
    if (!q) {
      const local = (await db.all(`SELECT * FROM records ${sql} ORDER BY seq DESC LIMIT ${limit}`, params)).map(out);
      const rows = local.length < limit ? mergeDesc(local, await archived({ ...rest, type: 'conversation' }, limit - local.length)) : local;
      return { turns: rows.map((r) => view(r, role)), nextBeforeSeq: rows.length === limit ? Number(rows[rows.length - 1].seq) : null };
    }
    if (!canSeeContent(role)) throw httpErr(403, 'searching conversation text needs the auditor or admin role');
    const needle = String(q).toLowerCase(); const hits = []; let scanned = 0; let before = null; let capped = false;
    while (hits.length < limit) {
      const w = before ? where({ ...rest, type: 'conversation', beforeSeq: before }) : { sql, params };
      const rows = await db.all(`SELECT * FROM records ${w.sql} ORDER BY seq DESC LIMIT 500`, w.params);
      if (!rows.length) break;
      for (const r of rows) { scanned++; const o = out(r); const d = o.data || {}; const text = ((d.messages || []).map((m) => m.content).join('\n') + '\n' + (d.response || '')).toLowerCase(); if (text.includes(needle)) hits.push(o); if (hits.length >= limit) break; }
      before = rows[rows.length - 1].seq;
      if (scanned >= scanCap) { capped = true; break; }
    }
    if (hits.length < limit && !capped && archiveOn()) {
      const n = archive.lit('%' + String(q).replace(/[%_\\]/g, (c) => '\\' + c) + '%');
      const more = await archived({ ...rest, type: 'conversation' }, limit - hits.length, 'DESC', ` AND (coalesce(prompt,'') ILIKE ${n} ESCAPE '\\' OR coalesce(response,'') ILIKE ${n} ESCAPE '\\')`);
      const merged = mergeDesc(hits, more); hits.length = 0; hits.push(...merged);
    }
    return { turns: hits, scanned, capped, nextBeforeSeq: hits.length >= limit ? Number(hits[hits.length - 1].seq) : null };
  }
  async function conversation(id, role = 'admin') {
    const local = (await db.all("SELECT * FROM records WHERE type = 'conversation' AND conversation_id = $1 ORDER BY ts, seq LIMIT 2000", [id])).map(out);
    const old = await archived({ type: 'conversation', conversationId: id }, 2000, 'ASC');
    const rows = mergeDesc(local, old).sort((a, b) => (new Date(a.ts) - new Date(b.ts)) || (Number(a.seq) - Number(b.seq)));
    if (!rows.length) throw httpErr(404, 'no such conversation');
    return { conversationId: id, turns: rows.map((r) => view(r, role)) };
  }
  // Which models are in use, and what changed.
  // 0.6.7: Metrics page. Counts only (never text), from local storage (the newest records; older archived ones are not counted yet).
  // range: hour | day | week | custom (since, until). Buckets adjust so a chart has at most about 120 bars.
  const BUCKETS = [60, 300, 900, 1800, 3600, 7200, 21600, 43200, 86400, 604800];
  async function traffic(f = {}) {
    const now = Date.now(); const span = { hour: 3600e3, day: 86400e3, week: 7 * 86400e3, month: 30 * 86400e3 };
    let until = f.until ? new Date(f.until).getTime() : now; let since = f.since ? new Date(f.since).getTime() : until - (span[f.range] || span.day);
    if (!Number.isFinite(since) || !Number.isFinite(until)) throw httpErr(400, 'since and until must be dates');
    if (until <= since) throw httpErr(400, '"To" must be after "From"');
    if (until - since > 366 * 86400e3) throw httpErr(400, 'pick a range of one year or less');
    const sec = BUCKETS.find((b) => (until - since) / 1000 / b <= 120) || BUCKETS[BUCKETS.length - 1];
    since = Math.floor(since / 1000 / sec) * sec * 1000;
    const w = ['ts >= $1', 'ts < $2']; const p = [new Date(since).toISOString(), new Date(until).toISOString()];
    if (f.actor) { p.push(String(f.actor)); w.push(`actor = $${p.length}`); }
    if (f.device) { p.push(String(f.device)); w.push(`device_id = $${p.length}`); }
    const W = w.join(' AND ');
    const SERIES = `CASE WHEN type = 'conversation' THEN 'turns' WHEN type = 'event' AND kind = 'web_resource_view' THEN 'webViews' WHEN type = 'event' THEN 'events' WHEN type = 'log' THEN 'logs' END`;
    const rows = await db.all(`SELECT floor(extract(epoch from ts) / ${sec})::bigint AS b, ${SERIES} AS s, count(*) AS n, count(DISTINCT actor) AS u FROM records WHERE ${W} AND type IN ('conversation','event','log') GROUP BY 1, 2`, p);
    const n = Math.ceil((until - since) / 1000 / sec); const start = since / 1000 / sec;
    const mk = () => new Array(n).fill(0); const series = { turns: mk(), webViews: mk(), events: mk(), logs: mk(), activeUsers: mk() };
    for (const r of rows) { const i = Number(r.b) - start; if (i < 0 || i >= n || !series[r.s]) continue; series[r.s][i] += Number(r.n); if (r.s === 'turns') series.activeUsers[i] = Number(r.u); }
    const top = async (col, extra = "type = 'conversation'") => (await db.all(`SELECT ${col} AS k, count(*) AS n FROM records WHERE ${W} AND ${extra} AND ${col} IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 15`, p)).map((x) => ({ key: x.k, n: Number(x.n) }));
    const totals = await db.get(`SELECT count(*) FILTER (WHERE type = 'conversation') AS turns, count(DISTINCT actor) FILTER (WHERE type = 'conversation') AS users, count(DISTINCT device_id) FILTER (WHERE type <> 'admin') AS devices,
        count(DISTINCT conversation_id) FILTER (WHERE type = 'conversation') AS threads, count(*) FILTER (WHERE type = 'event' AND kind = 'web_resource_view') AS web_views FROM records WHERE ${W}`, p);
    // filter choices: who and what was active in the range, regardless of the user/device filter
    const choices = { users: (await db.all("SELECT DISTINCT actor AS k FROM records WHERE ts >= $1 AND ts < $2 AND actor IS NOT NULL AND type <> 'admin' ORDER BY 1 LIMIT 500", p.slice(0, 2))).map((x) => x.k),
      devices: (await db.all('SELECT id, name, hostname FROM devices ORDER BY last_seen DESC LIMIT 500')).map((d) => ({ id: d.id, name: d.name || d.hostname || d.id })) };
    let backlog = null;   // with one device chosen: its reported backlog over time (metric backlog_count, highest value per bucket)
    if (f.device) { const b = await db.all(`SELECT floor(extract(epoch from ts) / ${sec})::bigint AS b, max(value) AS v FROM records WHERE ${W} AND type = 'metric' AND name = 'backlog_count' GROUP BY 1`, p); if (b.length) { backlog = new Array(n).fill(null); for (const r of b) { const i = Number(r.b) - start; if (i >= 0 && i < n) backlog[i] = Number(r.v); } } }
    return { since: new Date(since).toISOString(), until: new Date(until).toISOString(), bucketSeconds: sec, buckets: n, series, backlog,
      totals: { turns: Number(totals.turns), users: Number(totals.users), devices: Number(totals.devices), threads: Number(totals.threads), webViews: Number(totals.web_views) },
      byUser: await top('actor'), byDevice: await top('device_id'), byModel: await top('model'), bySite: await top('name', "type = 'event' AND kind = 'web_resource_view'"), choices,
      source: archiveOn() ? 'local storage only; older archived records are not counted here' : 'all stored records' };
  }
  async function models() {
    // per (model, provider, actor, device) from both stores, merged here so distinct counts stay exact
    const parts = await db.all(`SELECT model, provider, actor, device_id, count(*) AS n, min(ts) AS first_used, max(ts) AS last_used FROM records WHERE type = 'conversation' GROUP BY model, provider, actor, device_id`);
    if (archiveOn()) { const { below } = await archive.archiveBoundary(); parts.push(...await archive.aggregate(`SELECT model, provider, actor, device_id, count(*) AS n, min(ts) AS first_used, max(ts) AS last_used FROM lake WHERE seq < ${Number(below)} AND type = 'conversation' GROUP BY ALL`, { below, types: ['conversation'] })); }
    const agg = new Map();
    for (const x of parts) { const k = x.model + '\u0000' + x.provider; const a = agg.get(k) || { model: x.model, provider: x.provider, turns: 0, users: new Set(), devices: new Set(), first_used: null, last_used: null }; a.turns += Number(x.n); a.users.add(x.actor); a.devices.add(x.device_id); const f = new Date(x.first_used); const l = new Date(x.last_used); if (!a.first_used || f < a.first_used) a.first_used = f; if (!a.last_used || l > a.last_used) a.last_used = l; agg.set(k, a); }
    const used = [...agg.values()].sort((a, b) => b.last_used - a.last_used).map((a) => ({ ...a, users: a.users.size, devices: a.devices.size }));
    const changes = await db.all("SELECT seq, ts, device_id, actor, name AS action, model, provider, message FROM records WHERE type = 'event' AND kind = 'model_change' ORDER BY seq DESC LIMIT 200");
    let ch = changes.map((c) => ({ ...c, message: dec(c.message) }));
    if (ch.length < 200) ch = mergeDesc(ch, (await archived({ type: 'event', kind: 'model_change' }, 200 - ch.length)).map((r) => ({ seq: r.seq, ts: r.ts, device_id: r.device_id, actor: r.actor, action: r.name, model: r.model, provider: r.provider, message: r.message })));
    return { used, changes: ch };
  }
  async function devices() {
    const rows = await db.all(`SELECT d.*, k.name AS key_name, k.revoked_at AS key_revoked_at,
        (SELECT count(*) FROM records r WHERE r.device_id = d.id AND r.type = 'log' AND r.level IN ('error','fatal') AND r.ts > now() - interval '1 day') AS errors_24h,
        (SELECT count(*) FROM device_ip_history h WHERE h.device_id = d.id AND h.source = 'em' AND h.prev_ip IS NOT NULL) AS ip_changes
      FROM devices d LEFT JOIN api_keys k ON k.id = d.key_id ORDER BY d.last_seen DESC`);
    return rows.map((d) => ({ ...d, errors_24h: Number(d.errors_24h), ip_changes: Number(d.ip_changes || 0), system: d.system ? safeJson(dec(d.system)) : null, inventory: d.inventory ? safeJson(dec(d.inventory)) : null }));
  }
  async function device(id) {
    const d = (await devices()).find((x) => x.id === id); if (!d) throw httpErr(404, 'no such device');
    const metrics = await db.all(`SELECT name, count(*) AS n, max(ts) AS last_ts FROM records WHERE device_id = $1 AND type = 'metric' GROUP BY name ORDER BY name`, [id]);
    const ipHistory = await db.all('SELECT ts, source, ip, prev_ip FROM device_ip_history WHERE device_id = $1 ORDER BY ts DESC, id DESC LIMIT 100', [id]);
    const modeChanges = (await db.all("SELECT seq, ts, actor, data FROM records WHERE device_id = $1 AND type = 'event' AND kind = 'system' AND name = 'country_mode_change' ORDER BY seq DESC LIMIT 50", [id])).map((r) => { const x = safeJson(dec(r.data)) || {}; return { seq: Number(r.seq), ts: r.ts, actor: r.actor, from: x.from || null, to: x.to || null, reason: x.reason || null }; });
    return { ...d, metrics: metrics.map((m) => ({ ...m, n: Number(m.n) })), ipHistory, modeChanges };
  }
  // 0.6.7: choices for the Web activity filters (last 90 days, top 200 each). Counts and names only.
  async function webFacets() {
    const W = "type = 'event' AND kind = 'web_resource_view' AND ts > now() - interval '90 days'";
    const top = (col) => db.all(`SELECT ${col} AS value, count(*)::int AS n FROM records WHERE ${W} AND ${col} IS NOT NULL GROUP BY ${col} ORDER BY n DESC LIMIT 200`);
    const devs = await top('device_id'); const names = Object.fromEntries((await db.all('SELECT id, coalesce(name, hostname, id) AS label FROM devices')).map((d) => [d.id, d.label]));
    return { users: await top('actor'), sites: await top('name'), devices: devs.map((d) => ({ ...d, label: names[d.value] || d.value })) };
  }
  async function metricSeries(deviceId, name, sinceHours = 24) {
    const rows = await db.all(`SELECT ts, value FROM records WHERE device_id = $1 AND type = 'metric' AND name = $2 AND ts > now() - ($3 || ' hours')::interval ORDER BY ts LIMIT 5000`, [deviceId, name, String(Number(sinceHours) || 24)]);
    return rows;
  }
  async function overview() {
    const c = await db.get(`SELECT (SELECT count(*) FROM devices) AS devices, (SELECT count(*) FROM api_keys WHERE revoked_at IS NULL) AS active_keys,
      (SELECT count(*) FROM records) AS records, (SELECT count(*) FROM records WHERE received_at > now() - interval '1 day') AS records_24h,
      (SELECT count(*) FROM records WHERE type='log' AND level IN ('error','fatal') AND ts > now() - interval '1 day') AS errors_24h,
      (SELECT count(*) FROM records WHERE type='conversation') AS conversations, (SELECT count(*) FROM records WHERE type='conversation' AND received_at > now() - interval '1 day') AS conversations_24h,
      (SELECT count(DISTINCT conversation_id) FROM records WHERE type='conversation') AS threads, (SELECT count(DISTINCT model) FROM records WHERE type='conversation') AS models,
      (SELECT count(*) FROM records WHERE type='event' AND kind='kill_switch' AND ts > now() - interval '30 days') AS kill_switch_30d,
      (SELECT count(*) FROM records WHERE type='event' AND kind='model_change' AND ts > now() - interval '30 days') AS model_changes_30d,
      (SELECT count(*) FROM records WHERE type='event' AND kind='access' AND ts > now() - interval '30 days') AS access_30d,
      (SELECT min(ts) FROM records) AS oldest, (SELECT seq FROM chain_head WHERE id = 1) AS head_seq, (SELECT hash FROM chain_head WHERE id = 1) AS head_hash`);
    const s = await getSettings();
    if (archiveOn()) {
      try {
        const { below } = await archive.archiveBoundary();
        const a = await archive.archivedCounts(below);
        if (a) { c.records = Number(c.records) + Number(a.records || 0); c.conversations = Number(c.conversations) + Number(a.conversations || 0); if (a.oldest && (!c.oldest || new Date(a.oldest) < new Date(c.oldest))) c.oldest = a.oldest; }
      } catch (e) { /* archive unavailable: overview shows local numbers */ }
    }
    return { devices: Number(c.devices), activeKeys: Number(c.active_keys), records: Number(c.records), records24h: Number(c.records_24h), errors24h: Number(c.errors_24h), conversations: Number(c.conversations), conversations24h: Number(c.conversations_24h), threads: Number(c.threads), models: Number(c.models), killSwitch30d: Number(c.kill_switch_30d), modelChanges30d: Number(c.model_changes_30d), access30d: Number(c.access_30d), oldest: c.oldest, chainHead: { seq: c.head_seq, hash: c.head_hash }, settings: s, publicUrl: cfg.publicUrl, ingestUrl: cfg.publicUrl + '/v1/ingest', encryption: { atRest: cipher.enabled, activeKeyId: cipher.activeKid, searchableMessages: cfg.searchableMessages }, capture: { conversationText: cfg.captureContent !== false, redaction: redactor && redactor.enabled ? redactor.mode : 'off', metrics: cfg.acceptMetrics !== false, logs: cfg.acceptLogs !== false, apiCalls: cfg.acceptApiCalls !== false } };
  }

  // ---------- integrity ----------
  async function verify({ maxRecords = Infinity } = {}) {
    const anchor = await db.get('SELECT seq, hash, created_at FROM chain_anchors ORDER BY id DESC LIMIT 1');
    let prevHash = anchor ? anchor.hash : GENESIS; let lastSeq = anchor ? anchor.seq : 0; let checked = 0;
    const head = await db.get('SELECT seq, hash FROM chain_head WHERE id = 1');
    const started = Date.now();
    for (;;) {
      const rows = await db.all('SELECT * FROM records WHERE seq > $1 AND seq <= $2 ORDER BY seq LIMIT 2000', [lastSeq, head.seq]);
      if (!rows.length) break;
      let plain;
      try { plain = rows.map((r) => ({ ...r, message: dec(r.message), data: dec(r.data) })); }
      catch (e) { return { ok: false, checked, error: 'could not decrypt a record: ' + e.message, anchor, head }; }
      const v = verifyRows(plain, prevHash, lastSeq);
      if (!v.ok) return { ok: false, checked: checked + (v.seq - lastSeq - 1), seq: v.seq, error: v.error, anchor, head, ms: Date.now() - started };
      checked += rows.length; prevHash = v.lastHash; lastSeq = v.lastSeq;
      if (checked >= maxRecords) return { ok: true, partial: true, checked, lastSeq, anchor, head, ms: Date.now() - started };
    }
    if (lastSeq !== head.seq || prevHash !== head.hash) return { ok: false, checked, error: `chain ends at ${lastSeq} but the head says ${head.seq} (newest records missing)`, anchor, head, ms: Date.now() - started };
    return { ok: true, checked, fromSeq: (anchor ? anchor.seq : 0) + 1, toSeq: head.seq, anchor: anchor || null, head, ms: Date.now() - started, verifiedAt: new Date().toISOString() };
  }

  // ---------- export (auditor) ----------
  async function exportRecords(f = {}, format = 'json', actor) {
    const max = Math.min(Number(f.limit) || 100000, 100000);
    const { sql, params } = where(f);
    const old = await archived(f, max, 'ASC');
    const localRows = (await db.all(`SELECT * FROM records ${sql} ORDER BY seq ASC LIMIT ${Math.max(0, max - old.length) || 1}`, params)).map((r) => ({ ...out(r), _raw: dec(r.data) })).slice(0, Math.max(0, max - old.length));
    const seenSeq = new Set(old.map((r) => r.seq));
    const rows = [...old, ...localRows.filter((r) => !seenSeq.has(Number(r.seq)))].map((o) => { return { seq: o.seq, id: o.id, device_id: o.device_id, type: o.type, ts: o.ts, received_at: o.received_at, level: o.level, kind: o.kind, name: o.name, message: o.message, value: o.value, data: o._raw, actor: o.actor, model: o.model, provider: o.provider, conversation_id: o.conversation_id, hv: o.hv, prev_hash: o.prev_hash, hash: o.hash }; });
    const head = await db.get('SELECT seq, hash FROM chain_head WHERE id = 1');
    const filters = Object.fromEntries(Object.entries(f).filter(([k, v]) => v != null && v !== '' && k !== 'format'));
    const manifest = { product: require('./product').PRODUCT, exportedAt: new Date().toISOString(), exportedBy: actor ? actor.subject : null, server: cfg.publicUrl, filters, count: rows.length,
      firstSeq: rows.length ? rows[0].seq : null, lastSeq: rows.length ? rows[rows.length - 1].seq : null, chainHead: head, truncated: rows.length === max,
      hashAlgorithm: 'sha256(prev_hash + "\\n" + canonical([seq,id,device_id,type,ts,received_at,level,kind,name,message,value,data] + (hv >= 2 ? [actor,model,provider,conversation_id] : [])))' };
    let body; let contentType;
    if (format === 'csv') {
      const cols = ['seq', 'id', 'device_id', 'type', 'ts', 'received_at', 'level', 'kind', 'name', 'message', 'value', 'data', 'actor', 'model', 'provider', 'conversation_id', 'hv', 'prev_hash', 'hash'];
      // 0.6.6: conversation exports also get the prompt and the response as plain columns (the same text is still inside "data")
      if (rows.some((r) => r.type === 'conversation')) {
        cols.push('prompt', 'response');
        for (const r of rows) {
          if (r.type !== 'conversation') continue;
          let d = r.data; if (typeof d === 'string') { try { d = JSON.parse(d); } catch (_) { d = null; } }
          if (!d) continue;
          r.prompt = Array.isArray(d.messages) ? d.messages.map((m) => `${m.role}: ${m.content}`).join('\n') : '';
          r.response = d.response == null ? '' : d.response;
        }
      }
      const esc = (v) => { if (v == null) return ''; const s = String(v); return /[",\n\r]/.test(s) || /^[=+\-@\t]/.test(s) ? '"' + (/^[=+\-@\t]/.test(s) ? "'" : '') + s.replace(/"/g, '""') + '"' : s; };
      body = cols.join(',') + '\n' + rows.map((r) => cols.map((c) => esc(r[c])).join(',')).join('\n') + '\n';
      contentType = 'text/csv; charset=utf-8';
      manifest.recordsSha256 = sha256(body);
    } else {
      manifest.recordsSha256 = sha256(canonical(rows));
      body = JSON.stringify({ manifest, records: rows }, null, 1);
      contentType = 'application/json; charset=utf-8';
    }
    await audit('export', actor, { format, count: rows.length, filters, recordsSha256: manifest.recordsSha256 }, `Exported ${rows.length} records as ${format.toUpperCase()}`);
    return { body, contentType, manifest };
  }

  // ---------- settings & retention ----------
  const LR = cfg.localRetention || { value: cfg.retentionDays, unit: 'days' };
  const toDays = (v, unit) => (unit === 'days' ? v : unit === 'weeks' ? v * 7 : Math.round(v * 30.44));
  const DEFAULTS = { retentionDays: toDays(LR.value, LR.unit), retentionValue: LR.value, retentionUnit: LR.unit, legalHold: false };
  const UNIT_MAX = { days: 3650, weeks: 520, months: 120 };
  async function getSettings() {
    const rows = await db.all('SELECT key, value FROM settings');
    const s = { ...DEFAULTS }; const seen = new Set();
    for (const r of rows) if (r.key in DEFAULTS) { s[r.key] = r.value; seen.add(r.key); }   // only known settings: never expose internal keys (cookie secret, backup state)
    if (seen.has('retentionDays') && !seen.has('retentionValue')) { s.retentionValue = s.retentionDays; s.retentionUnit = 'days'; }   // set by 0.1/0.2
    return s;
  }
  async function putSettings(patch, actor) {
    const cur = await getSettings(); const next = {};
    if (patch.retentionDays != null && patch.retentionValue == null) { patch = { ...patch, retentionValue: patch.retentionDays, retentionUnit: 'days' }; }
    if (patch.retentionValue != null || patch.retentionUnit != null) {
      const unit = String(patch.retentionUnit || cur.retentionUnit || 'days'); if (!UNIT_MAX[unit]) throw httpErr(400, 'retentionUnit must be days, weeks or months');
      const v = Number(patch.retentionValue != null ? patch.retentionValue : cur.retentionValue);
      if (!Number.isInteger(v) || v < 1 || v > UNIT_MAX[unit]) throw httpErr(400, `local retention must be a whole number of ${unit} from 1 to ${UNIT_MAX[unit]}`);
      next.retentionValue = v; next.retentionUnit = unit; next.retentionDays = toDays(v, unit);
    }
    if (patch.legalHold != null) next.legalHold = !!patch.legalHold;
    for (const [k, v] of Object.entries(next)) await db.run('INSERT INTO settings (key, value) VALUES ($1, $2::jsonb) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value', [k, JSON.stringify(v)]);
    if (Object.keys(next).length) await audit('settings.update', actor, { from: Object.fromEntries(Object.keys(next).map((k) => [k, cur[k]])), to: next }, 'Changed retention settings');
    return getSettings();
  }
  // Retention removes the oldest records as one contiguous block (lowest seq first) and keeps an anchor with the
  // last removed seq + hash, so what remains still verifies end to end. Legal hold pauses it.
  function retentionCutoff(s, now) {
    const v = Number(s.retentionValue || s.retentionDays); const unit = s.retentionUnit || 'days';
    if (unit === 'months') { const d = new Date(now); d.setUTCMonth(d.getUTCMonth() - v); return d; }
    return new Date(now - v * (unit === 'weeks' ? 7 : 1) * DAY);
  }
  async function purge(actor, now = Date.now()) {
    const s = await getSettings();
    if (s.legalHold) return { ok: true, removed: 0, skipped: 'legal hold is on' };
    const cutoff = retentionCutoff(s, now).toISOString();
    // With streaming on, only records that are durably in object storage may leave local storage.
    const guard = archive && archive.configured() ? Number((await db.get('SELECT watermark FROM lake_state WHERE id = 1')).watermark) : null;
    // With log forwarding on, records that an enabled destination has not received yet stay too.
    const fwdGuard = forwardGuard ? await forwardGuard() : null;
    const res = await db.tx(async (t) => {
      await t.get('SELECT seq FROM chain_head WHERE id = 1 FOR UPDATE');
      // the newest record that is old enough, such that everything before it is also old enough (contiguous prefix)
      const firstYoung = await t.get('SELECT min(seq) AS seq FROM records WHERE received_at >= $1', [cutoff]);
      let upTo = firstYoung && firstYoung.seq != null ? firstYoung.seq - 1 : (await t.get('SELECT max(seq) AS seq FROM records')).seq;
      if (guard != null && upTo != null && upTo > guard) upTo = guard;
      if (fwdGuard != null && upTo != null && upTo > fwdGuard) upTo = fwdGuard;
      if (upTo == null || upTo < 1) return { removed: 0 };
      const last = await t.get('SELECT seq, hash FROM records WHERE seq <= $1 ORDER BY seq DESC LIMIT 1', [upTo]);
      if (!last) return { removed: 0 };
      await t.run("SELECT set_config('obs.allow_purge', 'on', true)");
      const del = await t.run('DELETE FROM records WHERE seq <= $1', [last.seq]);
      await t.run("SELECT set_config('obs.allow_purge', 'off', true)");
      await t.run('INSERT INTO chain_anchors (seq, hash, removed, reason) VALUES ($1, $2, $3, $4)', [last.seq, last.hash, del.changes, `local retention ${s.retentionValue || s.retentionDays} ${s.retentionUnit || 'days'}${guard != null ? ' (archived in object storage)' : ''}`]);
      return { removed: del.changes, throughSeq: last.seq };
    });
    if (res.removed) await audit('retention.purge', actor || { subject: 'retention-job', method: 'system', role: 'admin' }, { ...res, retentionValue: s.retentionValue, retentionUnit: s.retentionUnit, retentionDays: s.retentionDays, cutoff, archivedThroughSeq: guard, forwardedThroughSeq: fwdGuard }, `Retention removed ${res.removed} records older than ${s.retentionDays} days`);
    await db.run('DELETE FROM admin_sessions WHERE expires_at < now()');
    return { ok: true, ...res, cutoff };
  }

  return { traffic, cipher, setArchive, setForwardGuard, dec, retentionCutoff, conversations, conversation, models, canSeeContent, ingest, findKey, createKey, listKeys, revokeKey, renameKey, rotateKey, search, devices, device, webFacets, metricSeries, overview, verify, exportRecords, getSettings, putSettings, purge, audit, append };
}

function httpErr(status, message) { const e = new Error(message); e.status = status; return e; }
const safeJson = (s) => { try { return JSON.parse(s); } catch (_) { return null; } };
module.exports = { createStore, normalize, redact, httpErr, LEVELS, TYPES };
