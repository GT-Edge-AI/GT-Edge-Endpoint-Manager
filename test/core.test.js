'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { boot, sample } = require('./helpers');

let s; let key; let keyId;
test.before(async () => { s = await boot(); });
test.after(async () => { await s.stop(); });

test('health endpoint', async () => {
  const r = await s.api('GET', '/healthz');
  assert.equal(r.status, 200); assert.equal(r.body.ok, true); assert.equal(r.body.db, 'up');
});

test('admin API needs auth', async () => {
  assert.equal((await s.api('GET', '/api/overview')).status, 401);
  assert.equal((await s.api('GET', '/api/overview', null, { authorization: 'Bearer wrong' })).status, 401);
});

test('issue an API key (shown once, stored hashed)', async () => {
  const r = await s.admin('POST', '/api/keys', { name: 'Lab Mac (Tom)' });
  assert.equal(r.status, 201); assert.match(r.body.key, /^gtobs_[A-Za-z0-9_-]{43}$/);
  assert.equal(r.body.endpoint, r.body.publicUrl + '/v1/ingest');
  key = r.body.key; keyId = r.body.id;
  const list = await s.admin('GET', '/api/keys');
  assert.equal(list.body.keys.length, 1); assert.equal(list.body.keys[0].key, undefined);
  assert.ok(!JSON.stringify(list.body).includes(key));
  const rows = await s.sql('SELECT hash FROM api_keys');
  assert.notEqual(rows[0].hash, key);
});

test('ingest a Desktop payload and dedupe a resend', async () => {
  const p = sample('dev-1');
  const r = await s.api('POST', '/v1/ingest', p, { authorization: 'Bearer ' + key });
  assert.equal(r.status, 200, r.text);
  assert.deepEqual(r.body.accepted, { conversations: 2, events: 8, logs: 1, metrics: 1, system: 1, hostInventory: 0, telemetry: 0 });   // 0.6.7: host inventory and telemetry counts
  assert.equal(r.body.stored, 13); assert.equal(r.body.rejected.length, 0);
  assert.deepEqual(r.body.ignored, {});
  const again = await s.api('POST', '/v1/ingest', p, { authorization: 'Bearer ' + key });
  assert.equal(again.body.stored, 0); assert.equal(again.body.duplicates, 13);
});

test('ping works for the test-connection button', async () => {
  const r = await s.api('GET', '/v1/ping', null, { authorization: 'Bearer ' + key });
  assert.equal(r.status, 200); assert.equal(r.body.deviceId, 'dev-1'); assert.equal(r.body.keyName, 'Lab Mac (Tom)');
});

test('bad items are rejected one by one, good ones kept', async () => {
  const r = await s.api('POST', '/v1/ingest', { device: { id: 'dev-1' }, logs: [{ message: 'ok line' }, { level: 'loud', message: 'x' }, { level: 'info' }],
    events: [{ kind: 'weather', action: 'x' }, { kind: 'kill_switch' }], conversations: [{ prompt: 'no model' }, { model: 'm' }] }, { authorization: 'Bearer ' + key });
  assert.equal(r.status, 200); assert.equal(r.body.stored, 1); assert.equal(r.body.rejected.length, 6);
});

test('secrets are redacted and payloads encrypted at rest', async () => {
  const rows = await s.sql("SELECT data FROM records WHERE type = 'log'");
  for (const r of rows) assert.match(r.data, /^enc:v1:t1:/);
  const all = (await s.sql("SELECT string_agg(data, '') AS d FROM records"))[0].d;
  assert.ok(!all.includes('should-not-be-stored') && !all.includes('Acme') && !all.includes('hunter2'), 'no plaintext in the database');
  const found = await s.admin('GET', '/api/records?type=log&q=llama.cpp');
  assert.equal(found.body.records.length, 1);
  assert.equal(found.body.records[0].data.attrs.apiKey, '[redacted]');
  assert.equal(found.body.records[0].data.attrs.code, 1);
  const kill = (await s.admin('GET', '/api/records?kind=kill_switch')).body.records[0];
  assert.ok(!JSON.stringify(kill).includes('hunter2'), 'secret-looking fields in events are redacted');
});

test('search and filters', async () => {
  assert.equal((await s.admin('GET', '/api/records?type=log&level=error')).body.records.length, 1);
  assert.equal((await s.admin('GET', '/api/records?type=event&kind=model_change')).body.records[0].model, 'gemma-3-4b-it');
  assert.equal((await s.admin('GET', '/api/records?type=metric&name=cpu.usage')).body.records[0].value, 37.5);
  const api = (await s.admin('GET', '/api/records?type=event&kind=api_call')).body.records;
  assert.equal(api.length, 1); assert.match(api[0].message, /POST http:\/\/localhost:11434\/v1\/chat\/completions\?\[stripped\] -> 200 4100 ms/);
  assert.ok(!JSON.stringify(api[0]).includes('abc123') && !JSON.stringify(api[0]).includes('secret prompt') && !JSON.stringify(api[0]).includes('abcdefghijklmnop'), 'API call records keep no query strings, headers or bodies');
  assert.equal((await s.admin('GET', '/api/records?type=event&kind=access&actor=ana@example.com')).body.records.length, 1);
  assert.equal((await s.admin('GET', '/api/records?device=nope')).body.records.length, 0);
  const page = await s.admin('GET', '/api/records?limit=2');
  assert.equal(page.body.records.length, 2); assert.ok(page.body.nextBeforeSeq);
});

test('devices list shows latest system info', async () => {
  const r = await s.admin('GET', '/api/devices');
  assert.equal(r.body.devices.length, 1);
  const d = r.body.devices[0];
  assert.equal(d.app_version, '4.3.43'); assert.equal(d.system.engines.ollama.running, true); assert.equal(d.errors_24h, 1);
  const one = await s.admin('GET', '/api/devices/dev-1');
  assert.equal(one.body.id, 'dev-1');
});

test('one key per device: key bound on first use', async () => {
  const r = await s.api('POST', '/v1/ingest', sample('dev-2'), { authorization: 'Bearer ' + key });
  assert.equal(r.status, 403);
});

test('rename, rotate and revoke keys (all audited)', async () => {
  assert.equal((await s.admin('PATCH', `/api/keys/${keyId}`, { name: 'Lab Mac' })).status, 200);
  const rot = await s.admin('POST', `/api/keys/${keyId}/rotate`);
  assert.equal(rot.status, 201); assert.equal(rot.body.deviceId, 'dev-1');
  assert.equal((await s.api('GET', '/v1/ping', null, { authorization: 'Bearer ' + key })).status, 401);
  assert.equal((await s.api('GET', '/v1/ping', null, { authorization: 'Bearer ' + rot.body.key })).status, 200);
  assert.equal((await s.admin('POST', `/api/keys/${rot.body.id}/revoke`, { reason: 'laptop retired' })).status, 200);
  assert.equal((await s.api('GET', '/v1/ping', null, { authorization: 'Bearer ' + rot.body.key })).status, 401);
  const audit = await s.admin('GET', '/api/audit');
  const kinds = audit.body.records.map((r) => r.kind);
  for (const k of ['api_key.create', 'api_key.rename', 'api_key.rotate', 'api_key.revoke']) assert.ok(kinds.includes(k), k);
  assert.ok(!JSON.stringify(audit.body).includes(rot.body.key));
});

test('integrity verify passes', async () => {
  const r = await s.admin('GET', '/api/verify');
  assert.equal(r.body.ok, true, JSON.stringify(r.body)); assert.ok(r.body.checked > 12);
});

test('append-only: database refuses UPDATE / DELETE / TRUNCATE', async () => {
  await assert.rejects(s.sql("UPDATE records SET message = 'x' WHERE seq = 1"), /append-only/);
  await assert.rejects(s.sql('DELETE FROM records WHERE seq = 1'), /append-only/);
  await assert.rejects(s.sql('TRUNCATE records'), /append-only/);
});

test('auditor export: JSON and CSV with integrity hashes', async () => {
  const crypto = require('crypto');
  const { canonical, recordHash } = require('../src/integrity');
  const j = await s.admin('GET', '/api/export?format=json&type=conversation,log');
  assert.equal(j.status, 200); assert.match(j.headers.get('content-disposition'), /attachment/);
  const { manifest, records } = j.body;
  assert.equal(manifest.count, records.length);
  assert.equal(manifest.recordsSha256, crypto.createHash('sha256').update(canonical(records)).digest('hex'));
  for (const r of records) assert.equal(recordHash(r.prev_hash, r), r.hash);   // each record verifiable on its own
  const c = await s.admin('GET', '/api/export?format=csv');
  assert.match(c.text.split('\n')[0], /^seq,id,device_id,type,ts,received_at,level,kind,name,message,value,data,actor,model,provider,conversation_id,hv,prev_hash,hash(,prompt,response)?$/);
  assert.equal(c.headers.get('x-content-sha256'), crypto.createHash('sha256').update(c.text).digest('hex'));
});

test('tampering is detected', async () => {
  // A database superuser can bypass triggers; the hash chain still catches it.
  const enc = await s.sql("SELECT seq FROM records WHERE type = 'log' AND message LIKE 'llama.cpp%'");
  await s.sql(`SET session_replication_role = replica; UPDATE records SET message = 'nothing happened' WHERE seq = ${enc[0].seq}; SET session_replication_role = origin;`);
  const r = await s.admin('GET', '/api/verify');
  assert.equal(r.body.ok, false); assert.equal(r.body.seq, enc[0].seq); assert.match(r.body.error, /changed/);
  await s.sql(`SET session_replication_role = replica; UPDATE records SET message = 'llama.cpp server exited with code 1' WHERE seq = ${enc[0].seq}; SET session_replication_role = origin;`);
  assert.equal((await s.admin('GET', '/api/verify')).body.ok, true);
  const mid = (await s.sql('SELECT seq FROM records ORDER BY seq LIMIT 1 OFFSET 3'))[0].seq;
  await s.sql(`SET session_replication_role = replica; DELETE FROM records WHERE seq = ${mid}; SET session_replication_role = origin;`);
  const r2 = await s.admin('GET', '/api/verify');
  assert.equal(r2.body.ok, false); assert.match(r2.body.error, /gap|missing/);
});

test('Desktop 4.3.43 payload shape: schema 1, conversations inside events, userPrompt / modelResponse, API calls', async () => {
  const s = await boot();
  try {
    const key = (await s.admin('POST', '/api/keys', { name: 'desktop 4.3.43' })).body.key;
    const body = {
      schema: 1, sentAt: new Date().toISOString(), device: { id: 'mac-4343', name: 'Mac', app: { name: 'GT Edge Desktop', version: '4.3.43' } },
      events: [
        { id: 'cv1', kind: 'conversation', ts: new Date().toISOString(), feature: 'chat', model: 'llama3.2:3b', engine: 'ollama', ok: true, userPrompt: 'Summarize the policy for ana@example.com', modelResponse: 'The policy says X.', chatId: 'chat-77', requestId: 'r1' },
        { id: 'ac1', kind: 'api_call', ts: new Date().toISOString(), method: 'POST', host: 'localhost:11434', path: '/v1/chat/completions?key=abc', status: 200, ms: 4100, bytesIn: 10, bytesOut: 20, direction: 'out', category: 'engine' },
        { id: 'us1', kind: 'usage', ts: new Date().toISOString(), engine: 'ollama', model: 'llama3.2:3b', promptTokens: 5, completionTokens: 6 },
        { id: 'ks1', kind: 'kill_switch', action: 'killswitch:on', ts: new Date().toISOString() },
      ],
      metrics: [{ id: 'm1', ts: new Date().toISOString(), name: 'cpu.usage', value: 12, unit: '%' }],
    };
    const r = await s.api('POST', '/v1/ingest', body, { authorization: 'Bearer ' + key });
    assert.equal(r.status, 200, r.text); assert.deepEqual(r.body.rejected, []); assert.equal(r.body.accepted.conversations, 1);
    const turn = (await s.admin('GET', '/api/conversations/chat-77')).body.turns[0];
    assert.equal(turn.model, 'llama3.2:3b'); assert.match(turn.data.messages[0].content, /Summarize the policy/);
    assert.match(turn.data.response, /policy says X/); assert.equal(turn.data.model.engine, 'ollama'); assert.equal(turn.provider, 'ollama');
    const api = (await s.admin('GET', '/api/records?kind=api_call')).body.records[0];
    assert.match(api.message, /POST localhost:11434\/v1\/chat\/completions\?\[stripped\] -> 200 4100 ms/);
    // alias spellings
    const r2 = await s.api('POST', '/v1/ingest', { schema: 2, device: { id: 'mac-4343' }, conversations: [{ id: 'cv2', user_prompt: 'q', model_response: 'a', model: { id: 'm', provider: 'P' } }] }, { authorization: 'Bearer ' + key });
    assert.equal(r2.body.accepted.conversations, 1);
  } finally { await s.stop(); }
});

test('product name: GT Edge Endpoint Manager (clean rename in 0.6.5, no former names)', async () => {
  const { boot: b } = require('./helpers'); const s2 = await b();
  try {
    const info = (await s2.api('GET', '/v1/info')).body; assert.equal(info.product, 'GT Edge Endpoint Manager'); assert.equal(info.productId, 'gt-edge-endpoint-manager'); assert.equal(info.formerNames, undefined);
    assert.equal((await s2.api('GET', '/auth/config')).body.product, 'GT Edge Endpoint Manager');
    const key = (await s2.admin('POST', '/api/keys', { name: 'k' })).body.key; assert.match(key, /^gtobs_/, 'API key prefix unchanged for Desktop 4.3.43+');
    const ping = (await s2.api('GET', '/v1/ping', null, { authorization: 'Bearer ' + key })).body; assert.equal(ping.ok, true); assert.equal(ping.product, 'GT Edge Endpoint Manager');
    const html = (await s2.api('GET', '/')).text; assert.match(html, /<title>GT Edge Endpoint Manager<\/title>/); assert.ok(!/Observability and Audit<\/b>/.test(html));
    await assert.rejects(s2.sql('UPDATE records SET type = type'), /GT Edge Endpoint Manager: UPDATE on records is not allowed/);
    const exp = await s2.admin('GET', '/api/export?format=json'); assert.equal(JSON.parse(exp.text).manifest.product, 'GT Edge Endpoint Manager');
  } finally { await s2.stop(); }
});
