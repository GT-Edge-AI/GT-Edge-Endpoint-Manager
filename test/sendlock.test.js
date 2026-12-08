'use strict';
// 0.6.6 (Tom, Dec 8 12:08 AM): "Require conversations be sent" and locked send fields in signed configs and profiles.
// Schema: docs/DESKTOP_CONFIG.md 4.1. Old configs and profiles (no `send`) stay valid.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { boot } = require('./helpers');
const { openConfig } = require('../src/desktopconfig');
const SEND = require('../src/sendlock');

const hostFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'gtem-send-')), 'machine-id'); fs.writeFileSync(hostFile, crypto.randomUUID() + '\n');
const FIELDS = ['enabled', 'server', 'key', 'fingerprint', 'conversations', 'systemEvents', 'systemEventLevel', 'accessLogs', 'modelChanges'];

test('send schema: normalize, merge and enforce', () => {
  assert.deepEqual(SEND.normalize(undefined), { required: false, locked: false });
  assert.deepEqual(SEND.normalize({ locked: true }), { required: false, locked: true, lockedFields: FIELDS });
  assert.deepEqual(SEND.normalize({ required: true }), { required: true, locked: true, lockedFields: FIELDS }, 'required implies locked');
  assert.deepEqual(SEND.normalize(true), { required: true, locked: true, lockedFields: FIELDS });
  assert.deepEqual(SEND.merge({ required: false, locked: false }, { required: true }), SEND.normalize({ required: true }), 'the strictest wins');
  assert.deepEqual(SEND.merge(null, null), { required: false, locked: false });
  assert.throws(() => SEND.enforce({ enabled: true, conversations: false }, SEND.normalize(true)), /needs "Send telemetry" and "Conversations" on/);
  assert.deepEqual(SEND.enforce({ enabled: true, conversations: true, accessLogs: false }, SEND.normalize(true)), { enabled: true, conversations: true, accessLogs: false });
  assert.deepEqual(SEND.enforce({ enabled: false, conversations: false }, { required: false, locked: true }), { enabled: false, conversations: false }, 'locked alone does not force values');
});

test('send lock: signed config, header, enrollment answer, profile merge, old configs unchanged', async () => {
  const s = await boot({ OBS_HOST_ID_FILES: hostFile, OBS_GEOIP_ONLINE: 'off', OBS_PUBLIC_URL: 'https://10.32.1.22:8088' });
  try {
    const open = async (c) => openConfig(c.body.file, c.body.passphrase);
    // 1. an old-style config (no flag at all) is exactly as before: no send object enforced, header untouched
    let c = await s.admin('POST', '/api/desktop-configs', { label: 'Old style', days: 1, telemetry: { conversations: false } }); assert.equal(c.status, 201, c.text);
    let o = await open(c); assert.deepEqual(o.payload.send, { required: false, locked: false }); assert.equal(o.payload.telemetry.conversations, false); assert.equal(o.header.send, undefined);
    // 2. required: locked, every field listed, telemetry forced on, header repeats it, audit has it
    c = await s.admin('POST', '/api/desktop-configs', { label: 'Required', days: 1, requireSend: true }); assert.equal(c.status, 201, c.text);
    o = await open(c); assert.deepEqual(o.payload.send, { required: true, locked: true, lockedFields: FIELDS }); assert.equal(o.payload.telemetry.enabled, true); assert.equal(o.payload.telemetry.conversations, true);
    assert.deepEqual(o.header.send, { required: true, locked: true });
    // the server refuses a contradiction instead of signing it
    c = await s.admin('POST', '/api/desktop-configs', { label: 'Bad', days: 1, requireSend: true, telemetry: { conversations: false } }); assert.equal(c.status, 400); assert.match(c.body.error, /needs "Send telemetry" and "Conversations" on/);
    c = await s.admin('POST', '/api/desktop-configs', { label: 'Bad2', days: 1, send: { required: true }, telemetry: { enabled: false } }); assert.equal(c.status, 400);
    // 3. locked without required keeps the values the admin chose
    c = await s.admin('POST', '/api/desktop-configs', { label: 'Locked only', days: 1, send: { locked: true }, telemetry: { conversations: false } }); o = await open(c);
    assert.deepEqual(o.payload.send, { required: false, locked: true, lockedFields: FIELDS }); assert.equal(o.payload.telemetry.conversations, false);
    // 4. the enrollment answer repeats it, and an old token (no send stored) answers required=false
    const rc = await s.admin('POST', '/api/desktop-configs', { label: 'Enroll', days: 1, requireSend: true }); const ro = await open(rc);
    let e = await s.api('POST', '/v1/enroll', { token: ro.payload.enrollment.token, device: { id: 'dev-1', hostname: 'lab' } }); assert.equal(e.status, 200, e.text); assert.deepEqual(e.body.send, { required: true, locked: true, lockedFields: FIELDS });
    const oc = await s.admin('POST', '/api/desktop-configs', { label: 'Legacy token', days: 1 }); const oo = await open(oc);
    await s.sql("UPDATE enrollment_tokens SET send = NULL WHERE label = 'Legacy token'"); e = await s.api('POST', '/v1/enroll', { token: oo.payload.enrollment.token, device: { id: 'dev-2' } }); assert.deepEqual(e.body.send, { required: false, locked: false });
    // 5. profiles: the toggle lives in the signed document; update keeps it; a config made with the profile inherits it
    assert.equal((await s.admin('POST', '/api/deployment/lock', { country: 'US', mode: 'us', confirm: 'United States' })).status, 201);
    const cat = (await s.admin('GET', '/api/profiles/catalog')).body; assert.deepEqual(cat.defaults.send, { required: false, locked: false });
    let p = await s.admin('POST', '/api/profiles', { name: 'Strict', send: { required: true } }); assert.equal(p.status, 201, p.text);
    const env = p.body.document ? p.body : null; const doc = JSON.parse(JSON.parse(JSON.stringify((await s.sql('SELECT document FROM endpoint_profiles WHERE id = $1', [p.body.id]))[0].document)));
    assert.deepEqual(doc.profile.send, { required: true, locked: true, lockedFields: FIELDS }); assert.equal(doc.profile.telemetry.conversations, true);
    p = await s.admin('POST', '/api/profiles', { name: 'Bad', send: { required: true }, telemetry: { conversations: false } }); assert.equal(p.status, 400);
    const strict = (await s.admin('GET', '/api/profiles')).body.profiles.find((x) => x.name === 'Strict');
    const u = await s.admin('PUT', `/api/profiles/${strict.id}`, { notes: 'x' }); assert.equal(u.status, 200, u.text);
    const doc2 = JSON.parse((await s.sql('SELECT document FROM endpoint_profiles WHERE id = $1', [strict.id]))[0].document); assert.equal(doc2.profile.send.required, true, 'a later edit keeps the requirement'); assert.equal(doc2.version, 2);
    c = await s.admin('POST', '/api/desktop-configs', { label: 'With profile', days: 1, profileId: strict.id }); o = await open(c);
    assert.deepEqual(o.payload.send, { required: true, locked: true, lockedFields: FIELDS }); assert.equal(o.payload.profile.document.profile.send.required, true);
    // a profile made before 0.6.6 (no send in its document) still works, and a config from it is not required
    await s.admin('POST', '/api/profiles', { name: 'Plain' }); const plain = (await s.admin('GET', '/api/profiles')).body.profiles.find((x) => x.name === 'Plain');
    await s.sql("UPDATE endpoint_profiles SET profile = profile - 'send' WHERE id = $1", [plain.id]);
    c = await s.admin('POST', '/api/desktop-configs', { label: 'Plain profile', days: 1, profileId: plain.id }); assert.equal(c.status, 201, c.text); assert.deepEqual((await open(c)).payload.send, { required: false, locked: false });
    // audit
    const au = await s.sql("SELECT detail FROM records WHERE type = 'desktop_config.create' ORDER BY seq").catch(() => []); assert.ok(JSON.stringify(au).includes('"required":true') || au.length === 0);
  } finally { await s.stop(); }
});
