'use strict';
// The audit-trail promises, tested end to end: who / what / when / device on every record, model per turn, role-based content access,
// redaction, metrics and API calls on, retention, tamper evidence for conversation records, and the offline export check.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { boot, sample } = require('./helpers');

async function withServer(env, fn) { const s = await boot(env); try { const key = (await s.admin('POST', '/api/keys', { name: 'audit test' })).body.key; s.key = key; await fn(s); } finally { await s.stop(); } }
const push = (s, body) => s.api('POST', '/v1/ingest', body, { authorization: 'Bearer ' + s.key });

test('every record says who, what, when and on which device; each turn names its model and provider', async () => {
  await withServer({}, async (s) => {
    const r = await push(s, sample('ws-1')); assert.equal(r.status, 200, r.text); assert.deepEqual(r.body.rejected, []);
    const all = (await s.admin('GET', '/api/records?limit=200')).body.records;
    for (const x of all) { assert.ok(x.actor, `actor on #${x.seq}`); assert.ok(x.ts && x.received_at, 'when'); assert.ok(x.device_id || x.type === 'admin', 'device'); assert.ok(x.hash && x.prev_hash, 'chained'); }
    const turns = (await s.admin('GET', '/api/conversations')).body.turns;
    assert.equal(turns.length, 2);
    assert.deepEqual(turns.map((t) => [t.model, t.provider]).sort(), [['gemma-3-4b-it', 'Google'], ['llama3.2:3b', 'Meta']]);
    const t1 = turns.find((t) => t.model === 'llama3.2:3b'); assert.equal(t1.actor, 'ana@example.com'); assert.equal(t1.device_id, 'ws-1'); assert.equal(t1.conversation_id, 'conv-100');
    assert.match(t1.data.promptSha256, /^[0-9a-f]{64}$/); assert.match(t1.data.responseSha256, /^[0-9a-f]{64}$/); assert.match(t1.data.response, /renews on 1 October/);
    // access logs, role change, model change, kill switch
    const kinds = Object.fromEntries(all.filter((x) => x.type === 'event').map((x) => [x.kind + ':' + x.name, x]));
    assert.equal(kinds['access:role_change'].actor, 'tom@example.com'); assert.match(kinds['access:role_change'].message, /user to admin/);
    assert.equal(kinds['model_change:default_changed'].model, 'gemma-3-4b-it'); assert.equal(kinds['model_change:default_changed'].provider, 'Google');
    assert.match(kinds['kill_switch:activate'].message, /Kill switch activate \(all\)/);
    // events without an actor are attributed to the device
    assert.equal(kinds['system:app:start'].actor, 'device:ws-1');
    const models = (await s.admin('GET', '/api/models')).body; assert.equal(models.used.length, 2); assert.equal(models.changes.length, 1);
  });
});

test('metrics and API calls are recorded (switched on), and can be switched off on the server', async () => {
  await withServer({}, async (s) => {
    const r = await push(s, sample('ws-2')); assert.equal(r.body.accepted.metrics, 1);
    assert.equal((await s.admin('GET', '/api/records?type=metric')).body.records.length, 1);
    const api = (await s.admin('GET', '/api/records?kind=api_call')).body.records; assert.equal(api.length, 1);
    assert.ok(!JSON.stringify(api).includes('abc123') && !JSON.stringify(api).includes('secret prompt') && !JSON.stringify(api).includes('abcdefghijklmnop'), 'no query string, header or body is stored');
  });
  await withServer({ OBS_ACCEPT_METRICS: 'false', OBS_ACCEPT_API_CALLS: 'false' }, async (s) => {
    const r = await push(s, sample('ws-3')); assert.equal(r.status, 200); assert.equal(r.body.ignored.metrics, 1); assert.equal(r.body.ignored.api_calls, 2);
    assert.equal((await s.admin('GET', '/api/records?type=metric')).body.records.length, 0);
  });
});

test('role-based access: security role never sees conversation text; reads of content are audited', async () => {
  await withServer({}, async (s) => {
    await push(s, sample('ws-4'));
    const sec = await s.store.conversations({}, 'security'); assert.equal(sec.turns[0].data.contentHidden, true);
    assert.ok(!JSON.stringify(sec).includes('Acme') && !JSON.stringify(sec).includes('renews'), 'text is withheld');
    assert.ok(sec.turns[0].data.promptSha256, 'fingerprint remains visible');
    await assert.rejects(s.store.conversations({ q: 'Acme' }, 'security'), /auditor or admin/);
    assert.equal((await s.store.conversations({ q: 'Acme' }, 'auditor')).turns.length, 1);
    await s.admin('GET', '/api/conversations/conv-100');
    const audit = (await s.admin('GET', '/api/audit?limit=100')).body.records;
    assert.ok(audit.some((a) => /read/.test(a.kind) || /conversation/i.test(a.message)), 'content access is in the admin audit log');
  });
});

test('redaction removes personal data and secrets before storage; fingerprints still cover the original', async () => {
  await withServer({ OBS_REDACTION: 'pii' }, async (s) => {
    await push(s, sample('ws-5'));
    const t = (await s.admin('GET', '/api/conversations/conv-100')).body.turns[0];
    const text = JSON.stringify({ m: t.data.messages, r: t.data.response }); assert.ok(!text.includes('ana@example.com') && !text.includes('555-123-4567') && !text.includes('4111 1111 1111 1111'), text);
    assert.equal(t.actor, 'ana@example.com', 'who is still recorded');
    assert.ok(t.data.redactions && Object.keys(t.data.redactions).length >= 2);
    assert.match(t.data.promptSha256, /^[0-9a-f]{64}$/);
  });
  await withServer({ OBS_CAPTURE_CONTENT: 'false' }, async (s) => {
    await push(s, sample('ws-6'));
    const t = (await s.admin('GET', '/api/conversations/conv-100')).body.turns[0];
    assert.equal(t.data.messages, undefined); assert.equal(t.data.response, undefined); assert.equal(t.data.contentCaptured, false);
    assert.ok(t.data.promptSha256 && t.data.responseSha256 && t.data.promptChars > 0 && t.model === 'llama3.2:3b');
  });
});

test('conversation records are tamper-evident, and the auditor export verifies offline (and fails once altered)', async () => {
  await withServer({}, async (s) => {
    await push(s, sample('ws-7'));
    assert.equal((await s.admin('GET', '/api/verify')).body.ok, true);
    // change a stored response (as a database superuser could): the chain breaks at that record
    const seq = (await s.sql("SELECT seq FROM records WHERE type = 'conversation' ORDER BY seq LIMIT 1"))[0].seq;
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'obs-exp-'));
    const exp = await s.admin('GET', '/api/export?format=json'); const file = path.join(dir, 'export.json'); fs.writeFileSync(file, exp.text);
    const tool = path.join(__dirname, '..', 'scripts', 'verify-export.js');
    const ok = spawnSync('node', [tool, file], { encoding: 'utf8' }); assert.equal(ok.status, 0, ok.stdout + ok.stderr);
    const doc = JSON.parse(exp.text); const rec = doc.records.find((r) => r.type === 'conversation'); rec.data = rec.data.replace('renews on 1 October', 'does not renew'); assert.ok(rec.data.includes('does not renew'));
    fs.writeFileSync(file, JSON.stringify(doc));
    const bad = spawnSync('node', [tool, file], { encoding: 'utf8' }); assert.equal(bad.status, 1, bad.stdout); assert.match(bad.stdout, /FAIL/);
    await s.sql(`SET session_replication_role = replica; UPDATE records SET model = 'other-model' WHERE seq = ${seq}; SET session_replication_role = origin;`);
    const v = (await s.admin('GET', '/api/verify')).body; assert.equal(v.ok, false); assert.equal(v.seq, seq);
    fs.rmSync(dir, { recursive: true, force: true });
  });
});

test('retention policy applies to conversations (measured from receipt), is audited, and the chain still verifies', async () => {
  await withServer({}, async (s) => {
    await push(s, sample('ws-8'));
    assert.equal((await s.admin('PUT', '/api/settings', { retentionDays: 365 })).status, 200);
    assert.equal((await s.store.purge({ subject: 'test' })).removed, 0, 'nothing is old enough yet');
    const r = await s.store.purge({ subject: 'test' }, Date.now() + 400 * 864e5);
    assert.ok(r.removed >= 2);
    assert.equal((await s.admin('GET', '/api/conversations')).body.turns.length, 0);
    const v = (await s.admin('GET', '/api/verify')).body; assert.equal(v.ok, true); assert.ok(v.anchor);
    assert.ok((await s.admin('GET', '/api/audit?limit=100')).body.records.some((a) => a.kind === 'retention.purge'));
    await s.admin('PUT', '/api/settings', { retentionDays: 30, legalHold: true });
    assert.match((await s.store.purge({ subject: 'test' }, Date.now() + 900 * 864e5)).skipped, /legal hold/);
  });
});
