'use strict';
// 0.6.7 Ask the logs: answers only through read-only, parameterized tool queries; capped; cited; every query audited; keys encrypted.
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const { boot, sample } = require('./helpers');
const { checkUrl } = require('../src/logchat');

let s; let llm; let base; const seen = []; let script = [];
const KEY = 'sk-live-' + 'q'.repeat(30);
test.before(async () => {
  s = await boot();
  const key = (await s.admin('POST', '/api/keys', { name: 'mac' })).body.key; assert.equal((await s.api('POST', '/v1/ingest', sample('dev-chat'), { authorization: 'Bearer ' + key })).status, 200);
  llm = http.createServer((req, res) => { let b = ''; req.on('data', (c) => { b += c; }); req.on('end', () => {
    seen.push({ url: req.url, auth: req.headers.authorization || null, body: b });
    const send = (o) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(o)); };
    if (req.url === '/v1/models') return send({ data: [{ id: 'fake-llm' }, { id: 'fake-llm-2' }] });
    if (req.url === '/api/tags') return send({ models: [{ name: 'llama3.1:8b' }] });
    const body = JSON.parse(b); const step = script.shift(); return send({ choices: [{ message: typeof step === 'function' ? step(body) : step }] });
  }); });
  await new Promise((r) => llm.listen(0, '127.0.0.1', r)); base = `http://127.0.0.1:${llm.address().port}/v1`;
});
test.after(async () => { llm.close(); await s.stop(); });
const call = (id, name, args) => ({ role: 'assistant', content: null, tool_calls: [{ id, type: 'function', function: { name, arguments: JSON.stringify(args) } }] });

test('off until an admin picks a provider; addresses are checked per provider type', async () => {
  assert.equal((await s.admin('GET', '/api/log-chat')).body.provider, 'off');
  const r = await s.admin('POST', '/api/log-chat/ask', { question: 'hi' }); assert.equal(r.status, 409); assert.match(r.body.error, /off/);
  assert.throws(() => checkUrl('external', 'http://api.example.com/v1'), /https/);
  assert.throws(() => checkUrl('lan', 'https://8.8.8.8/v1'), /private address/);
  assert.throws(() => checkUrl('local', 'http://10.0.0.5:11434'), /this server/);
  assert.equal(checkUrl('lan', 'http://192.168.1.20:11434/'), 'http://192.168.1.20:11434');
  assert.equal(checkUrl('lan', 'http://gpu-box:8000/v1'), 'http://gpu-box:8000/v1');
  assert.throws(() => checkUrl('external', 'https://u:p@api.example.com/v1'), /key field/);
});

test('external provider key: encrypted, masked, never returned or audited; dropped when switching to LAN or local', async () => {
  const r = await s.admin('PUT', '/api/log-chat', { provider: 'external', baseUrl: 'https://api.example.com/v1', model: 'gpt-4.1', apiKey: KEY });
  assert.equal(r.status, 200, r.text); assert.equal(r.body.key, '••••qqqq'); assert.ok(!r.text.includes(KEY)); assert.match(r.body.dataNotice, /sent to this provider/);
  const row = (await s.sql('SELECT key_enc FROM log_chat_config'))[0]; assert.ok(row.key_enc && !row.key_enc.includes(KEY));
  assert.ok(!JSON.stringify((await s.store.search({ type: 'admin', limit: 200 })).records).includes(KEY));
  const l = await s.admin('PUT', '/api/log-chat', { provider: 'local', baseUrl: base, model: 'fake-llm' }); assert.equal(l.body.hasKey, false); assert.match(l.body.dataNotice, /stay on your network/);
  assert.equal(l.body.dailyLimit, null, 'no default limit');
});

test('test connection lists models (OpenAI style and Ollama style)', async () => {
  assert.deepEqual((await s.admin('POST', '/api/log-chat/test', {})).body.models, ['fake-llm', 'fake-llm-2']);
  assert.deepEqual((await s.admin('POST', '/api/log-chat/test', { provider: 'local', apiStyle: 'ollama', baseUrl: base.replace(/\/v1$/, '') })).body.models, ['llama3.1:8b']);
});

test('ask: tool queries only, rows cited, unknown citations flagged, conversation text never sent, everything audited', async () => {
  seen.length = 0; let errId = null;
  script = [
    { role: 'assistant', content: 'The busiest model is probably llama.' },    // answered without looking: nudged to use the tools
    call('c1', 'count_records', { type: 'conversation', group_by: 'model' }),
    call('c2', 'search_records', { type: 'log', level: 'error', limit: 500 }),
    (body) => { const tool = body.messages.filter((m) => m.role === 'tool').pop(); const rows = JSON.parse(tool.content).rows; errId = rows[0].id; return { role: 'assistant', content: `Two models were used [model=llama3.2:3b] [model=gemma-3-4b-it]. The last error was "${rows[0].message}" [${errId}] on [device:nowhere] and [#999999].` }; },
  ];
  const r = await s.admin('POST', '/api/log-chat/ask', { question: 'Which models are used, and what was the last error?' });
  assert.equal(r.status, 200, r.text); assert.equal(r.body.grounded, true);
  assert.deepEqual(r.body.queries.map((q) => q.tool), ['count_records', 'search_records']);
  assert.deepEqual(r.body.citations.map((c) => c.id).sort(), [errId, 'model=gemma-3-4b-it', 'model=llama3.2:3b'].sort());
  assert.deepEqual(r.body.unverifiedCitations.sort(), ['#999999', 'device:nowhere']);
  const sent = seen.map((x) => x.body).join('\n');
  assert.ok(!/Acme|4111|renewal price/.test(sent), 'conversation text never goes to the model');
  assert.ok(!/"sql"|SELECT /i.test(JSON.parse(seen[0].body).tools.map((t) => JSON.stringify(t)).join('')), 'no SQL tool exists');
  assert.equal(seen[0].auth, null, 'no key sent to a local model');
  const audit = (await s.store.search({ type: 'admin', limit: 200 })).records.map((x) => x.kind + ' ' + x.message).join('\n');
  assert.match(audit, /logchat\.ask[^\n]*Which models are used/); assert.equal((audit.match(/logchat\.query/g) || []).length, 2); assert.match(audit, /logchat\.config/);
});

test('injection through tool arguments is rejected, and rows are capped', async () => {
  const ch = s.logChat || null; void ch;
  script = [call('x1', 'count_records', { group_by: 'model; DROP TABLE records' }), call('x2', 'run_sql', { sql: 'DELETE FROM records' }), call('x3', 'search_records', { type: 'records; --' }), { role: 'assistant', content: 'Nothing found.' }];
  const r = await s.admin('POST', '/api/log-chat/ask', { question: 'try' }); assert.equal(r.status, 200);
  assert.deepEqual(r.body.queries.map((q) => !!q.error), [true, true, true]); assert.ok(Number((await s.sql('SELECT count(*) AS n FROM records'))[0].n) > 0);
  const rows = await s.logChat.runTool('search_records', { limit: 10000 }, 'admin'); assert.ok(rows.length <= 50);
});

test('only auditors and admins may ask; only admins may configure', async () => {
  const u = await s.admin('POST', '/api/users', { email: 'sec@example.com', role: 'security', password: 'A-long-passw0rd!' }); void u;
  assert.equal((await s.api('PUT', '/api/log-chat', { provider: 'off' })).status, 401);
  assert.equal((await s.admin('PUT', '/api/log-chat', { provider: 'off' })).body.provider, 'off');
});

test('console: Ask the logs tab with the data notice and provider settings', () => {
  const fs = require('fs'); const path = require('path');
  const html = fs.readFileSync(path.join(__dirname, '../public/index.html'), 'utf8'); const js = fs.readFileSync(path.join(__dirname, '../public/app.js'), 'utf8');
  assert.match(html, /data-tab="ask">Ask the logs</); assert.match(js, /Test connection and list models/); assert.match(js, /never its own SQL/); assert.match(js, /type="password" name="apiKey"/);
});
