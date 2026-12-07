'use strict';
// "Click and go": everything after deployment is done in the web console. Storage with a connection test, streaming,
// users and roles, single sign-on and the first-run setup are all managed over the console API, with no environment
// editing, and secrets are never returned or logged.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const { boot, sample } = require('./helpers');
const { startFakeS3 } = require('./fake-s3');

const SECRET = 'console-secret-' + crypto.randomBytes(12).toString('hex');
const cookieOf = (r) => (r.headers.getSetCookie() || []).map((c) => c.split(';')[0]).find((c) => c.startsWith('gtobs_session=') && c.length > 14);

test('first run: storage, streaming and setup completion entirely from the console', async () => {
  const fake = await startFakeS3({ bucket: 'obs-console' });
  const s = await boot();
  try {
    let st = (await s.admin('GET', '/api/setup')).body;
    assert.equal(st.completed, false); assert.equal(st.steps.storage, false); assert.equal(st.steps.encryption, true); assert.ok(st.masterKey);
    assert.equal((await s.admin('GET', '/auth/config')).body.setup.completed, false);
    const form = { provider: 'minio', endpoint: fake.url, bucket: fake.bucket, prefix: 'console', accessKeyId: fake.accessKeyId, secretAccessKey: SECRET, pathStyle: true };
    // a wrong secret fails the connection test and is not saved
    const bad = await s.admin('POST', '/api/storage/test', { ...form, secretAccessKey: 'wrong-' + SECRET });
    if (bad.status === 400) assert.match(bad.body.error, /Connection test failed/);   // the fake accepts any signature; the real-S3 suite covers rejection
    assert.equal((await s.admin('PUT', '/api/storage', { ...form, bucket: 'Bad Bucket' })).status, 400);
    const t = await s.admin('POST', '/api/storage/test', form); assert.equal(t.status, 200, t.text); assert.match(t.body.message, /Connected/);
    assert.equal([...fake.objects.keys()].filter((k) => k.includes('_connection-test')).length, 0, 'test object cleaned up');
    const saved = await s.admin('PUT', '/api/storage', form); assert.equal(saved.status, 200, saved.text);
    assert.equal(saved.body.configured, true); assert.equal(saved.body.secretSet, true); assert.ok(!saved.text.includes(SECRET), 'secret never returned');
    assert.ok(!(await s.admin('GET', '/api/storage')).text.includes(SECRET));
    const row = (await s.sql("SELECT value FROM settings WHERE key = 'storage'"))[0].value; assert.match(row.secretAccessKey, /^enc:v1:/); assert.ok(!JSON.stringify(row).includes(SECRET));
    // streaming switched on from the console: the archive is written with the console storage settings
    assert.equal((await s.admin('PUT', '/api/lake/settings', { flushSeconds: 0 })).status, 400);
    const lk = await s.admin('PUT', '/api/lake/settings', { enabled: true, flushSeconds: 3600 }); assert.equal(lk.status, 200, lk.text); assert.equal(lk.body.enabled, true);
    const key = (await s.admin('POST', '/api/keys', { name: 'desktop' })).body.key;
    assert.equal((await s.api('POST', '/v1/ingest', sample('d-1'), { authorization: 'Bearer ' + key })).status, 200);
    const up = await s.admin('POST', '/api/lake/flush'); assert.equal(up.status, 200, up.text);
    assert.ok([...fake.objects.keys()].some((k) => k.startsWith('console/lake/') && k.endsWith('.parquet')), 'archive written to the bucket chosen in the console');
    const lake = (await s.admin('GET', '/api/lake')).body; assert.equal(lake.encryption, 'on'); assert.ok(lake.watermark > 0);
    // once an archive exists the location is fixed, but credentials can still be rotated
    const moved = await s.admin('PUT', '/api/storage', { bucket: 'other-bucket' }); assert.equal(moved.status, 409); assert.match(moved.body.error, /cannot change/);
    assert.equal((await s.admin('PUT', '/api/storage', { secretAccessKey: SECRET + 'x', test: false })).status, 200);
    // completion
    st = (await s.admin('POST', '/api/setup/complete')).body; assert.equal(st.completed, true); assert.equal(st.steps.streaming, true); assert.equal(st.steps.apiKeys, true);
    // audit: every change recorded, no secret anywhere
    const audit = (await s.admin('GET', '/api/audit?limit=200')).body.records; const kinds = audit.map((x) => x.kind);
    for (const k of ['storage.test', 'storage.update', 'lake.settings', 'setup.complete']) assert.ok(kinds.includes(k), k);
    assert.ok(!JSON.stringify(audit).includes(SECRET)); assert.deepEqual(audit.find((x) => x.kind === 'storage.update').data.changed.includes('secret key'), true);
    assert.ok(!JSON.stringify(await s.sql('SELECT * FROM records')).includes(SECRET));
    // only admins
    assert.equal((await s.api('GET', '/api/storage')).status, 401);
  } finally { await s.stop(); await fake.close(); }
});

test('settings given by the server administrator (environment) are shown as locked and cannot be changed in the console', async () => {
  const fake = await startFakeS3({ bucket: 'obs-env' });
  const s = await boot({ OBS_BACKUP_PROVIDER: 'minio', OBS_BACKUP_S3_ENDPOINT: fake.url, OBS_BACKUP_S3_BUCKET: fake.bucket, OBS_BACKUP_S3_ACCESS_KEY_ID: fake.accessKeyId, OBS_BACKUP_S3_SECRET_ACCESS_KEY: SECRET });
  try {
    const v = (await s.admin('GET', '/api/storage')).body; assert.equal(v.lockedByServer.bucket, true); assert.equal(v.bucket, 'obs-env'); assert.ok(!JSON.stringify(v).includes(SECRET));
    const r = await s.admin('PUT', '/api/storage', { bucket: 'console-bucket', test: false }); assert.equal(r.status, 200); assert.equal(r.body.bucket, 'obs-env');
  } finally { await s.stop(); await fake.close(); }
});

test('users and roles: temporary password, forced change, lockout, role change and disable take effect immediately', async () => {
  const s = await boot();
  try {
    const c = await s.admin('POST', '/api/users', { email: 'Rita@Example.com', name: 'Rita', role: 'auditor' }); assert.equal(c.status, 201, c.text);
    const temp = c.body.temporaryPassword; assert.ok(temp && temp.length >= 12); assert.equal(c.body.user.email, 'rita@example.com'); assert.equal(c.body.user.mustChange, true);
    assert.ok(!JSON.stringify((await s.admin('GET', '/api/users')).body).includes('scrypt$'), 'no password hashes in the API');
    assert.equal((await s.admin('POST', '/api/users', { email: 'rita@example.com', role: 'auditor' })).status, 409);
    assert.equal((await s.admin('POST', '/api/users', { email: 'x@example.com', role: 'owner' })).status, 400);
    // sign in with the temporary password: must choose a new one before anything else
    let r = await s.api('POST', '/auth/login', { email: 'rita@example.com', password: temp }); assert.equal(r.status, 200); assert.equal(r.body.user.mustChange, true);
    let cookie = cookieOf(r); assert.ok(cookie);
    assert.equal((await s.api('GET', '/api/records', null, { cookie })).status, 403);
    assert.equal((await s.api('POST', '/auth/password', { current: temp, password: 'short' }, { cookie })).status, 400);
    const pw = 'Correct horse battery ' + crypto.randomBytes(4).toString('hex');
    assert.equal((await s.api('POST', '/auth/password', { current: temp, password: pw }, { cookie })).status, 200);
    assert.equal((await s.api('GET', '/api/records', null, { cookie })).status, 200);
    assert.equal((await s.api('GET', '/api/storage', null, { cookie })).status, 403, 'auditor cannot change settings');
    assert.equal((await s.api('POST', '/auth/login', { email: 'rita@example.com', password: temp })).status, 401, 'temporary password no longer works');
    // role change is effective on the next request
    assert.equal((await s.admin('PATCH', '/api/users/rita%40example.com', { role: 'admin' })).status, 200);
    r = await s.api('POST', '/auth/login', { email: 'rita@example.com', password: pw }); cookie = cookieOf(r);
    assert.equal((await s.api('GET', '/api/storage', null, { cookie })).status, 200);
    assert.equal((await s.api('PATCH', '/api/users/rita%40example.com', { disabled: true }, { cookie })).status, 400, 'cannot disable yourself');
    // disabling signs the user out everywhere
    assert.equal((await s.admin('PATCH', '/api/users/rita%40example.com', { disabled: true })).status, 200);
    assert.equal((await s.api('GET', '/api/records', null, { cookie })).status, 401);
    assert.equal((await s.api('POST', '/auth/login', { email: 'rita@example.com', password: pw })).status, 401);
    // lockout after repeated failures
    await s.admin('POST', '/api/users', { email: 'sam@example.com', role: 'security' });
    for (let i = 0; i < 5; i++) assert.equal((await s.api('POST', '/auth/login', { email: 'sam@example.com', password: 'wrong password ' + i })).status, 401);
    assert.equal((await s.api('POST', '/auth/login', { email: 'sam@example.com', password: 'anything at all' })).status, 429);
    const reset = await s.admin('POST', '/api/users/sam%40example.com/reset-password'); assert.equal(reset.status, 200);
    r = await s.api('POST', '/auth/login', { email: 'sam@example.com', password: reset.body.temporaryPassword }); assert.equal(r.status, 200, 'reset unlocks');
    const audit = (await s.admin('GET', '/api/audit?limit=200')).body.records; const kinds = audit.map((x) => x.kind);
    for (const k of ['user.create', 'user.update', 'user.password_change', 'user.password_reset', 'login', 'login.failed']) assert.ok(kinds.includes(k), k);
    const text = JSON.stringify(audit); assert.ok(!text.includes(temp) && !text.includes(pw) && !text.includes(reset.body.temporaryPassword) && !text.includes('scrypt$'), 'no passwords in the audit log');
    assert.equal((await s.admin('GET', '/api/setup')).body.steps.account, false, 'no active admin account yet');
    await s.admin('POST', '/api/users', { email: 'boss@example.com', role: 'admin' });
    assert.equal((await s.admin('GET', '/api/setup')).body.steps.account, true);
  } finally { await s.stop(); }
});

test('single sign-on configured in the console: discovery test, secret hidden, role from the user list', async () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'RS256', use: 'sig' };
  const ISS = 'https://idp.example.test'; let nonce; let email = 'sec@corp.example';
  const jwt = (claims) => { const h = Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'k1', typ: 'JWT' })).toString('base64url'); const p = Buffer.from(JSON.stringify(claims)).toString('base64url'); return `${h}.${p}.${crypto.sign('RSA-SHA256', Buffer.from(`${h}.${p}`), privateKey).toString('base64url')}`; };
  const json = (o) => new Response(JSON.stringify(o), { status: 200, headers: { 'content-type': 'application/json' } });
  const fetchImpl = async (url, opts) => {
    const u = String(url);
    if (!u.startsWith(ISS)) return fetch(url, opts);
    if (u.endsWith('/.well-known/openid-configuration')) return json({ issuer: ISS, authorization_endpoint: ISS + '/authorize', token_endpoint: ISS + '/token', jwks_uri: ISS + '/jwks' });
    if (u.endsWith('/jwks')) return json({ keys: [jwk] });
    if (u.endsWith('/token')) { const now = Math.floor(Date.now() / 1000); return json({ id_token: jwt({ iss: ISS, aud: 'console-client', sub: 'u1', email, email_verified: true, name: 'Sec', nonce, iat: now, exp: now + 300 }) }); }
    return new Response('no', { status: 404 });
  };
  const s = await boot({}, { fetchImpl });
  try {
    assert.equal((await s.api('GET', '/auth/config')).body.sso, null);
    assert.equal((await s.admin('PUT', '/api/sso', { issuer: 'http://insecure.test', clientId: 'x' })).status, 400);
    const t = await s.admin('POST', '/api/sso/test', { issuer: ISS }); assert.equal(t.status, 200, t.text);
    const csec = 'sso-secret-' + crypto.randomBytes(8).toString('hex');
    const p = await s.admin('PUT', '/api/sso', { issuer: ISS, clientId: 'console-client', clientSecret: csec, providerName: 'Corp SSO', allowedDomains: 'corp.example' });
    assert.equal(p.status, 200, p.text); assert.equal(p.body.secretSet, true); assert.equal(p.body.domainRole, 'auditor'); assert.ok(!p.text.includes(csec)); assert.match(p.body.redirectUri, /\/auth\/oidc\/callback$/);
    assert.equal((await s.api('GET', '/auth/config')).body.sso.name, 'Corp SSO');
    await s.admin('POST', '/api/users', { email, role: 'security', sso: true });
    const login = async () => {
      const st = await fetch(s.base + '/auth/oidc/start', { redirect: 'manual' }); const loc = new URL(st.headers.get('location')); nonce = loc.searchParams.get('nonce');
      const cb = await fetch(`${s.base}/auth/oidc/callback?code=abc&state=${loc.searchParams.get('state')}`, { headers: { cookie: st.headers.get('set-cookie').split(';')[0] }, redirect: 'manual' });
      return cookieOf(cb);
    };
    let cookie = await login(); assert.ok(cookie);
    assert.equal((await s.api('GET', '/auth/config', null, { cookie })).body.user.role, 'security', 'role from the console user list');
    email = 'other@corp.example'; cookie = await login();
    assert.equal((await s.api('GET', '/auth/config', null, { cookie })).body.user.role, 'auditor', 'domain members get the default role chosen in the console');
    email = 'out@elsewhere.example'; assert.equal(await login(), undefined, 'other domains are refused');
    const audit = JSON.stringify((await s.admin('GET', '/api/audit?limit=200')).body.records);
    assert.ok(audit.includes('"sso.update"') && audit.includes('"sso.test"')); assert.ok(!audit.includes(csec));
    assert.match((await s.sql("SELECT value FROM settings WHERE key = 'sso'"))[0].value.clientSecret, /^enc:v1:/);
  } finally { await s.stop(); }
});

test('the console has no SQL or code anywhere: every task is a form or a button', async () => {
  const s = await boot();
  try {
    const html = (await s.api('GET', '/')).text; const js = (await s.api('GET', '/app.js')).text;
    for (const id of ['setup-wizard', 'settings-storage', 'settings-streaming', 'settings-encryption', 'settings-users', 'settings-sso', 'login-password']) assert.ok(html.includes(`id="${id}"`), id);
    assert.ok(!/\bSELECT\b[\s\S]{0,40}\bFROM\b/.test(html), 'no SQL in the page');
    for (const route of ['/api/storage/test', '/api/encryption/rotate', '/api/encryption/rewrap', '/api/users', '/api/sso/test', '/api/setup/complete', '/api/lake/flush', '/api/verify']) assert.ok(js.includes(route), route);
  } finally { await s.stop(); }
});

test('real object storage: the console connection test rejects a wrong secret and accepts the right one', { skip: !process.env.TEST_S3_ENDPOINT && 'TEST_S3_ENDPOINT not set' }, async () => {
  const s = await boot();
  try {
    const form = { provider: 'minio', endpoint: process.env.TEST_S3_ENDPOINT, bucket: process.env.TEST_S3_BUCKET, prefix: 'console-real-' + crypto.randomBytes(3).toString('hex'), accessKeyId: process.env.TEST_S3_KEY_ID, secretAccessKey: process.env.TEST_S3_SECRET };
    const bad = await s.admin('POST', '/api/storage/test', { ...form, secretAccessKey: 'wrong-secret-value' }); assert.equal(bad.status, 400); assert.match(bad.body.error, /Connection test failed/);
    assert.ok(!bad.text.includes(process.env.TEST_S3_SECRET) && !bad.text.includes('wrong-secret-value'));
    assert.equal((await s.admin('PUT', '/api/storage', { ...form, secretAccessKey: 'wrong-secret-value' })).status, 400, 'not saved when the test fails');
    assert.equal((await s.admin('GET', '/api/storage')).body.configured, false);
    assert.equal((await s.admin('PUT', '/api/storage', form)).status, 200);
    assert.equal((await s.admin('PUT', '/api/lake/settings', { enabled: true })).status, 200);
    await s.api('POST', '/v1/ingest', sample('real-1'), { authorization: 'Bearer ' + (await s.admin('POST', '/api/keys', { name: 'k' })).body.key });
    const up = await s.admin('POST', '/api/lake/flush'); assert.equal(up.status, 200, up.text); assert.ok(up.body.records > 0 && up.body.encrypted);
    const v = (await s.admin('GET', '/api/verify')).body; assert.equal(v.ok, true, JSON.stringify(v)); assert.ok(v.archive.encryptedFiles > 0);
    const audit = JSON.stringify((await s.admin('GET', '/api/audit?limit=100')).body.records); assert.ok(!audit.includes(process.env.TEST_S3_SECRET));
  } finally { await s.stop(); }
});
