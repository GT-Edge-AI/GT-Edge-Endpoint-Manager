'use strict';
// 0.6.5 (Tom, Dec 7 1:47 PM): endpoint profiles. Admins say what each GT Edge Desktop endpoint may use; every version is
// signed; Desktop gets it in the config file, at enrollment and on every sync.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { boot } = require('./helpers');
const { openConfig } = require('../src/desktopconfig');
const P = require('../src/profiles');

const hostFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'gtem-prof-')), 'machine-id'); fs.writeFileSync(hostFile, crypto.randomUUID() + '\n');
const SPKI = Buffer.from('302a300506032b6570032100', 'hex');
const verify = (env, pubRaw) => crypto.verify(null, Buffer.from(env.documentJson, 'utf8'), crypto.createPublicKey({ key: Buffer.concat([SPKI, Buffer.from(pubRaw, 'base64url')]), format: 'der', type: 'spki' }), Buffer.from(env.signature, 'base64url'));

test('catalog: Desktop models and providers, never a Chinese model family', () => {
  assert.ok(P.CAT.models.length >= 5); assert.ok(P.CAT.providers.length >= 10); assert.ok(P.CAT.fedramp.length >= 1);
  for (const m of P.CAT.models) assert.ok(!P.isBlocked(m.id) && !P.isBlocked(m.name) && !P.isBlocked(m.official || ''), m.id);
  for (const id of ['qwen2.5:7b', 'deepseek-r1:8b', 'Qwen/Qwen3-8B', 'moonshotai/Kimi-K2', 'THUDM/glm-4-9b', 'yi:9b', 'internlm2', 'baichuan2']) assert.ok(P.isBlocked(id), id);
  for (const id of ['llama3.2:3b', 'gemma3:4b', 'mistral:7b', 'phi4']) assert.ok(!P.isBlocked(id), id);
  assert.ok(!P.CAT.providers.some((p) => /china/i.test(p.country || '')));
  assert.deepEqual(P.stricterModes('us'), ['us', 'usmil', 'private']); assert.deepEqual(P.stricterModes('eu'), ['eu', 'private']); assert.deepEqual(P.stricterModes(null), []);
});

test('profiles: lock first, stricter modes only, signed versions, assignment, sync with 304, audit', async () => {
  const s = await boot({ OBS_HOST_ID_FILES: hostFile, OBS_GEOIP_ONLINE: 'off', OBS_PUBLIC_URL: 'https://10.32.1.22:8088' });
  try {
    assert.equal((await s.admin('POST', '/api/profiles', { name: 'x' })).status, 409, 'needs the Deployment country lock');
    assert.equal((await s.admin('POST', '/api/deployment/lock', { country: 'US', mode: 'us', confirm: 'United States' })).status, 201);
    const cat = (await s.admin('GET', '/api/profiles/catalog')).body;
    assert.equal(cat.serverMode, 'us'); assert.deepEqual(cat.modes.map((m) => m.id), ['us', 'usmil', 'private']); assert.equal(cat.blockedFamilies, undefined); assert.ok(cat.defaults);
    assert.equal((await s.admin('POST', '/api/profiles', { name: 'EU', dataMode: 'eu' })).status, 400, 'a profile cannot be wider than the server');
    let r = await s.admin('POST', '/api/profiles', { name: 'Bad', models: { allow: [], custom: ['qwen2.5:7b'] } }); assert.equal(r.status, 400); assert.match(r.body.error, /Chinese model family/);
    assert.equal((await s.admin('POST', '/api/profiles', { name: 'Bad', models: { allow: ['not-a-model'] } })).status, 400);
    assert.equal((await s.admin('POST', '/api/profiles', { name: 'Bad', dataMode: 'usmil', engines: ['ollama', 'remote'], providers: ['openai'] })).status, 400, 'US Military: FedRAMP only');
    assert.equal((await s.admin('POST', '/api/profiles', { name: 'Bad', updates: { channel: 'pinned' } })).status, 400);
    const m = cat.models.slice(0, 2).map((x) => x.id);
    r = await s.admin('POST', '/api/profiles', { name: 'Finance laptops', models: { allow: m, custom: ['ollama:llama3.2:3b'] }, engines: ['ollama', 'remote'], providers: [cat.providers[0].id], telemetry: { level: 'info' }, updates: { channel: 'pinned', pinnedVersion: '4.3.66' } });
    assert.equal(r.status, 201, r.text); const prof = r.body;
    assert.equal(prof.version, 1); assert.deepEqual(prof.profile.models.allow, m); assert.equal(prof.profile.allowChineseModels, false); assert.equal(prof.document.type, 'gt-edge-em-endpoint-profile');
    assert.deepEqual(prof.document.deployment, { country: 'US', mode: 'us', region: 'us', isEu: false });
    assert.equal((await s.admin('POST', '/api/profiles', { name: 'finance LAPTOPS' })).status, 409, 'names are unique');
    const priv = await s.admin('POST', '/api/profiles', { name: 'Sterile', dataMode: 'private', engines: ['llamacpp', 'remote'], providers: [cat.providers[0].id], features: { webSearch: true } });
    assert.equal(priv.status, 201); assert.equal(priv.body.profile.localModelsOnly, true); assert.deepEqual(priv.body.profile.engines, ['llamacpp']); assert.deepEqual(priv.body.profile.providers, []); assert.equal(priv.body.profile.features.webSearch, false);

    // a Desktop config carries the signed profile; enrollment assigns it to the new key
    const c = await s.admin('POST', '/api/desktop-configs', { label: 'Lab PC', days: 7, profileId: prof.id }); assert.equal(c.status, 201, c.text);
    const { header, payload } = await openConfig(c.body.file, c.body.passphrase);
    assert.equal(payload.profile.document.profileId, prof.id); assert.ok(verify(payload.profile, header.signer.publicKey), 'profile signature verifies with the config signing key');
    const tampered = JSON.parse(JSON.stringify(payload.profile)); tampered.documentJson = tampered.documentJson.replace('"lockSettings":true', '"lockSettings":false'); assert.ok(!verify(tampered, header.signer.publicKey));
    const en = await s.api('POST', '/v1/enroll', { token: payload.enrollment.token, device: { id: 'lab-pc' } }); assert.equal(en.status, 200, en.text);
    assert.equal(en.body.profile.document.version, 1); const key = en.body.apiKey;
    const A = { authorization: 'Bearer ' + key };
    r = await s.api('GET', '/v1/profile', null, A); assert.equal(r.status, 200); assert.equal(r.body.version, 1); assert.ok(['unsigned', 'verified'].includes(r.body.serverIntegrity));
    r = await s.api('GET', '/v1/profile', null, { ...A, 'if-none-match': '"1"' }); assert.equal(r.status, 304);
    let keys = (await s.admin('GET', '/api/keys')).body.keys; let k = keys.find((x) => x.profile_id === prof.id); assert.equal(k.profile_version_seen, 1); assert.equal(k.profile_version, 1);

    // a change is a new signed version; the device sees it on its next sync
    r = await s.admin('PUT', `/api/profiles/${prof.id}`, { telemetry: { level: 'error' } }); assert.equal(r.status, 200); assert.equal(r.body.version, 2); assert.equal(r.body.profile.telemetry.level, 'error');
    const ing = await s.api('POST', '/v1/ingest', { schema: 2, sentAt: new Date().toISOString(), device: { id: 'lab-pc' }, events: [] }, A); assert.equal(ing.body.profileVersion, 2);
    r = await s.api('GET', '/v1/profile', null, { ...A, 'if-none-match': '"1"' }); assert.equal(r.status, 200); assert.equal(r.body.profile.document.version, 2);
    // move the device to another profile, then archive the first one
    assert.equal((await s.admin('POST', `/api/profiles/${prof.id}/archive`)).status, 409, 'still in use');
    assert.equal((await s.admin('PUT', `/api/keys/${k.id}/profile`, { profileId: priv.body.id })).status, 200);
    assert.equal((await s.admin('POST', `/api/profiles/${prof.id}/archive`)).status, 200);
    keys = (await s.admin('GET', '/api/keys')).body.keys; k = keys.find((x) => x.id === k.id); assert.equal(k.profile_id, priv.body.id); assert.equal(k.profile_version_seen, null);
    const list = (await s.admin('GET', '/api/profiles')).body.profiles; assert.ok(list.find((p) => p.id === prof.id).archived_at); assert.equal(list.find((p) => p.id === priv.body.id).devices, 1);
    const kinds = (await s.sql("SELECT kind FROM records WHERE kind LIKE 'profile.%'")).map((x) => x.kind);
    for (const want of ['profile.create', 'profile.update', 'profile.assign', 'profile.archive']) assert.ok(kinds.includes(want), want);
    assert.equal((await s.api('GET', '/api/profiles')).status, 401);
  } finally { await s.stop(); }
});
