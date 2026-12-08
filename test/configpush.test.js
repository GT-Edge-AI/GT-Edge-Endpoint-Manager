'use strict';
// 0.6.7 (CONFIG_PUSH_CONTRACT.md): config push of inference endpoints, agent templates and per-host provider keys, wrapped
// end to end to each host's X25519 key, gated by the host's signed allow list, pulled on check-in, audited by reference only.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto'); const fs = require('fs'); const os = require('os'); const path = require('path');
const { boot } = require('./helpers');
const { openConfig } = require('../src/desktopconfig');
const { canonical } = require('../src/integrity');
const { unwrapKey, wrapKey } = require('../src/configpush');

const hostFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'gtem-push-')), 'machine-id'); fs.writeFileSync(hostFile, crypto.randomUUID() + '\n');
const SPKI_ED = Buffer.from('302a300506032b6570032100', 'hex');
const KEY1 = 'sk-proj-' + crypto.randomBytes(20).toString('hex'); const KEY2 = 'sk-proj-' + crypto.randomBytes(20).toString('hex');
let s; let apiKey; let signerPub; let hostPriv; let ref; let ep; let tpl; let etag;
const dev = (m, p, b, h = {}) => s.api(m, p, b, { authorization: 'Bearer ' + apiKey, ...h });

test.before(async () => {
  s = await boot({ OBS_HOST_ID_FILES: hostFile, OBS_GEOIP_ONLINE: 'off', OBS_PUBLIC_URL: 'https://10.32.1.22:8088' });
  assert.equal((await s.admin('POST', '/api/deployment/lock', { country: 'US', mode: 'us', confirm: 'United States' })).status, 201);
  const prof = (await s.admin('POST', '/api/profiles', { name: 'Managed', engines: ['ollama', 'remote'], allow: { enabled: true, models: { families: ['gpt', 'llama'] }, providers: { exact: ['azure-openai', 'ollama'] } } })).body;
  const c = await s.admin('POST', '/api/desktop-configs', { label: 'Lab PC', profileId: prof.id }); const { header, payload } = await openConfig(c.body.file, c.body.passphrase); signerPub = header.signer.publicKey;
  const e = await s.api('POST', '/v1/enroll', { token: payload.enrollment.token, device: { id: 'dev-push' } }); assert.equal(e.status, 200, e.text); apiKey = e.body.apiKey;
});
test.after(async () => { await s.stop(); });

test('wrap and unwrap: the AAD binds host, key ref, version and provider', () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519'); const pub = publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('base64url');
  const w = wrapKey({ hostPublicKey: pub, hostKeyId: 'hk_1', keyRef: 'key_a', keyVersion: 2, provider: 'openai', value: 'secret-value' });
  assert.equal(w.alg, 'x25519-hkdf-sha256-aes256gcm'); assert.equal(unwrapKey(w, { hostPrivateKey: privateKey, keyRef: 'key_a', keyVersion: 2, provider: 'openai' }), 'secret-value');
  for (const bad of [{ keyRef: 'key_b', keyVersion: 2, provider: 'openai' }, { keyRef: 'key_a', keyVersion: 3, provider: 'openai' }, { keyRef: 'key_a', keyVersion: 2, provider: 'other' }]) assert.throws(() => unwrapKey(w, { hostPrivateKey: privateKey, ...bad }));
  const w2 = wrapKey({ hostPublicKey: pub, hostKeyId: 'hk_1', keyRef: 'key_a', keyVersion: 2, provider: 'openai', value: 'secret-value' }); assert.notEqual(w.epk, w2.epk, 'fresh ephemeral key every wrap'); assert.notEqual(w.iv, w2.iv);
});

test('nothing pushed by default: the profile answer keeps its old shape', async () => {
  const r = await dev('GET', '/v1/profile'); assert.equal(r.status, 200); assert.equal(r.body.push, undefined);
  const v = (await s.admin('GET', '/api/push')).body; assert.deepEqual([v.endpoints, v.templates, v.keys, v.assignments].map((x) => x.length), [0, 0, 0, 0]);
});

test('validation: no secrets in headers, URLs or templates; https only (loopback http allowed)', async () => {
  const base = { name: 'X', provider: 'azure-openai', baseUrl: 'https://acme.openai.azure.com/openai/v1', models: ['gpt-4o'] };
  for (const [b, re] of [[{ headers: { Authorization: 'x' } }, /looks like a secret/], [{ headers: { 'x-env': 'Bearer abcdefghijkl' } }, /looks like a secret/], [{ baseUrl: 'http://acme.example.com/v1' }, /https/], [{ baseUrl: 'https://a.example.com/v1?api_key=1' }, /contains a key/], [{ models: [] }, /approved models/]]) {
    const r = await s.admin('POST', '/api/inference-endpoints', { ...base, ...b }); assert.equal(r.status, 400, JSON.stringify(b)); assert.match(r.body.error, re);
  }
  assert.equal((await s.admin('POST', '/api/inference-endpoints', { ...base, name: 'Local', provider: 'ollama', baseUrl: 'http://127.0.0.1:11434/v1', models: ['llama3.2:3b'] })).status, 201);
  const t = await s.admin('POST', '/api/agent-templates', { name: 'Bad', content: { system: 'use key ' + KEY1 } }); assert.equal(t.status, 400); assert.match(t.body.error, /looks like a key/);
  assert.equal((await s.admin('POST', '/api/provider-keys', { provider: 'azure-openai', value: 'short' })).status, 400);
  assert.equal((await s.api('POST', '/api/provider-keys', { provider: 'x', value: KEY1 })).status, 401);
});

test('a key is delivered only wrapped to the registered host key; signed push; ETag; values never returned or audited', async () => {
  const k = await s.admin('POST', '/api/provider-keys', { provider: 'azure-openai', label: 'Azure EU', value: KEY1 }); assert.equal(k.status, 201, k.text); ref = k.body.keyRef;
  ep = (await s.admin('POST', '/api/inference-endpoints', { name: 'Azure OpenAI (EU)', provider: 'azure-openai', baseUrl: 'https://acme.openai.azure.com/openai/v1', models: ['gpt-4o', 'o3'], headers: { 'api-version': '2024-10-21' }, auth: { type: 'header', header: 'api-key', keyRef: ref } })).body.id;
  const other = (await s.admin('POST', '/api/inference-endpoints', { name: 'OpenAI', provider: 'openai', baseUrl: 'https://api.openai.com/v1', models: ['gpt-4o'] })).body.id;
  tpl = (await s.admin('POST', '/api/agent-templates', { name: 'Contract reviewer', mode: 'locked', content: { systemPrompt: 'Review contracts.', model: 'gpt-4o', temperature: 0.2 } })).body.id;
  for (const [itemType, itemId] of [['endpoint', ep], ['endpoint', other], ['key', ref], ['template', tpl]]) assert.equal((await s.admin('PUT', '/api/assignments', { itemType, itemId, targets: ['host:dev-push'] })).status, 200);
  // before the host registers its key: endpoints and template, no key, and the console says why
  let r = await dev('GET', '/v1/profile'); assert.equal(r.status, 200); assert.equal(r.body.push.keys.length, 0); assert.deepEqual(r.body.push.inferenceEndpoints.map((e) => e.id), [ep]);
  let st = (await s.admin('GET', '/api/push')).body.hosts.find((h) => h.device_id === 'dev-push');
  assert.ok(st.skipped.some((x) => x.item === ref && /not registered its public key/.test(x.reason))); assert.ok(st.skipped.some((x) => x.item === other && /does not approve the provider "openai"/.test(x.reason)));
  // register the host key
  const kp = crypto.generateKeyPairSync('x25519'); hostPriv = kp.privateKey; const pub = kp.publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('base64url');
  assert.equal((await dev('POST', '/v1/host-key', { publicKey: 'AAAA' })).status, 400);
  const hk = await dev('POST', '/v1/host-key', { publicKey: pub, algorithm: 'x25519' }); assert.equal(hk.status, 200, hk.text); assert.match(hk.body.hostKeyId, /^hk_[a-f0-9]{16}$/);
  r = await dev('GET', '/v1/profile'); const push = r.body.push;
  assert.equal(push.keys.length, 1); const pk = push.keys[0]; assert.equal(pk.keyRef, ref); assert.equal(pk.keyVersion, 1); assert.deepEqual(pk.endpointIds, [ep]); assert.equal(pk.wrapped.hostKeyId, hk.body.hostKeyId);
  assert.equal(unwrapKey(pk.wrapped, { hostPrivateKey: hostPriv, keyRef: ref, keyVersion: 1, provider: 'azure-openai' }), KEY1, 'the host can unwrap it');
  assert.ok(!r.text.includes(KEY1), 'never in plain text on the wire');
  assert.deepEqual(push.inferenceEndpoints[0].auth, { type: 'header', header: 'api-key', keyRef: ref, keyVersion: 1 }); assert.deepEqual(push.inferenceEndpoints[0].models, ['gpt-4o'], 'models the allow list does not approve are left out');
  assert.equal(push.agentTemplates[0].mode, 'locked'); assert.equal(push.agentTemplates[0].contentSha256, crypto.createHash('sha256').update(canonical(push.agentTemplates[0].content)).digest('hex'));
  // signature over the canonical push with the config signing key
  const pubKey = crypto.createPublicKey({ key: Buffer.concat([SPKI_ED, Buffer.from(signerPub, 'base64url')]), format: 'der', type: 'spki' });
  assert.ok(crypto.verify(null, Buffer.from(canonical(push), 'utf8'), pubKey, Buffer.from(r.body.pushSignature.signature, 'base64url')));
  assert.ok(!crypto.verify(null, Buffer.from(canonical({ ...push, version: push.version + 1 }), 'utf8'), pubKey, Buffer.from(r.body.pushSignature.signature, 'base64url')));
  etag = r.body.etag; assert.equal(r.headers.get('etag'), `"${etag}"`);
  assert.equal((await dev('GET', '/v1/profile', null, { 'if-none-match': `"${etag}"` })).status, 304);
  // console and audit: references only
  const list = await s.admin('GET', '/api/push'); assert.ok(!list.text.includes(KEY1)); assert.equal(list.body.keys[0].masked, '••••••••'); assert.equal(list.body.keys[0].last4, null);
  await s.admin('PATCH', '/api/provider-keys/' + ref, { showLast4: true }); assert.equal((await s.admin('GET', '/api/push')).body.keys[0].masked, '••••' + KEY1.slice(-4));
  const raw = await s.sql('SELECT value_enc FROM provider_keys WHERE key_ref = $1', [ref]); assert.ok(!raw[0].value_enc.includes(KEY1), 'encrypted at rest');
  const audit = JSON.stringify((await s.store.search({ type: 'admin', limit: 500 })).records); assert.ok(!audit.includes(KEY1)); assert.match(audit, /Delivered provider key key_[a-f0-9]+ v1 to dev-push/); assert.match(audit, /registered host key hk_/);
  const exp = await fetch(s.base + '/api/export?format=json', { headers: { authorization: 'Bearer ' + require('./helpers').ADMIN } }); assert.ok(!(await exp.text()).includes(KEY1), 'not in exports');
  st = (await s.admin('GET', '/api/push')).body.hosts.find((h) => h.device_id === 'dev-push'); assert.equal(st.version, push.version);
  // ack
  assert.equal((await dev('POST', '/v1/push/ack', { version: push.version, applied: { endpoints: [ep], templates: [tpl], keys: [{ keyRef: ref, keyVersion: 1, fingerprint: crypto.createHash('sha256').update(KEY1).digest('hex').slice(0, 8) }] } })).status, 200);
  st = (await s.admin('GET', '/api/push')).body.hosts.find((h) => h.device_id === 'dev-push'); assert.equal(st.applied_version, push.version); assert.equal(st.keys_held[0].keyRef, ref);
});

test('rotate re-wraps a new version; revoke lists it as revoked until the host confirms removal', async () => {
  assert.equal((await s.admin('POST', `/api/provider-keys/${ref}/rotate`, { value: KEY2 })).body.version, 2);
  let r = await dev('GET', '/v1/profile', null, { 'if-none-match': `"${etag}"` }); assert.equal(r.status, 200, 'changed, so not 304'); const v2 = r.body.push.version;
  assert.equal(unwrapKey(r.body.push.keys[0].wrapped, { hostPrivateKey: hostPriv, keyRef: ref, keyVersion: 2, provider: 'azure-openai' }), KEY2);
  assert.equal(r.body.push.inferenceEndpoints[0].auth.keyVersion, 2);
  assert.equal((await s.admin('POST', `/api/provider-keys/${ref}/revoke`)).status, 200);
  r = await dev('GET', '/v1/profile'); assert.equal(r.body.push.keys.length, 0); assert.deepEqual(r.body.push.revoked.map((x) => x.keyRef), [ref]); assert.ok(r.body.push.version > v2);
  r = await dev('GET', '/v1/profile'); assert.deepEqual(r.body.push.revoked.map((x) => x.keyRef), [ref], 'kept until confirmed');
  await dev('POST', '/v1/push/ack', { version: r.body.push.version, applied: { endpoints: [ep], templates: [tpl], keys: [] }, removed: { keys: [ref] } });
  r = await dev('GET', '/v1/profile'); assert.deepEqual(r.body.push.revoked, [], 'removed after the host confirmed');
  const audit = JSON.stringify((await s.store.search({ type: 'admin', limit: 500 })).records); for (const x of ['provider_key.rotate', 'provider_key.revoke', 'push.keys_removed', 'assignment.update', 'endpoint.create', 'template.create']) assert.ok(audit.includes(x), x); assert.ok(!audit.includes(KEY2));
});

test('a host whose allow list is off gets no endpoints or keys, and the console says why', async () => {
  const k2 = (await s.admin('POST', '/api/keys', { name: 'plain', deviceId: 'dev-plain' })).body.key;
  const k = (await s.admin('POST', '/api/provider-keys', { provider: 'azure-openai', value: KEY1 })).body.keyRef;
  await s.admin('PUT', '/api/assignments', { itemType: 'key', itemId: k, targets: ['all'], exclude: ['host:dev-push'] });
  await s.admin('PUT', '/api/assignments', { itemType: 'endpoint', itemId: ep, targets: ['all'] });
  await s.api('POST', '/v1/ingest', { schema: 2, device: { id: 'dev-plain' } }, { authorization: 'Bearer ' + k2 });
  const r = await s.api('GET', '/v1/profile', null, { authorization: 'Bearer ' + k2 }); assert.equal(r.status, 200); assert.equal(r.body.push, undefined, 'nothing deliverable, old shape');
  const st = (await s.admin('GET', '/api/push')).body.hosts.find((h) => h.device_id === 'dev-plain'); assert.ok(st.skipped.every((x) => /allow list is off/.test(x.reason)));
  const mine = await dev('GET', '/v1/profile'); assert.ok(!mine.body.push.keys.some((x) => x.keyRef === k), 'a host-level exclude wins');
});

test('console: Config push tab with endpoints, templates, keys (masked), groups, assignments and host status', () => {
  const html = fs.readFileSync(path.join(__dirname, '../public/index.html'), 'utf8'); const js = fs.readFileSync(path.join(__dirname, '../public/app.js'), 'utf8');
  assert.match(html, /data-tab="push"[^>]*>Config push</); assert.match(js, /Provider API keys/); assert.match(js, /type="password"[^>]*name="value"/); assert.match(js, /Inference endpoints/); assert.match(js, /Agent templates/);
});
