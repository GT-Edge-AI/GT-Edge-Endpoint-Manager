'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const tls = require('tls');
const { execFileSync } = require('child_process');
const { boot, sample, ADMIN } = require('./helpers');
const { ObsClient } = require('../client/gtedge-obs-client');
const { makeCipher, generateKey } = require('../src/crypto');

// ---- a tiny fake OpenID Connect provider ----
const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'RS256', use: 'sig' };
let idp; let idpUrl; let nextEmail = 'tom@example.com'; let lastNonce;
const jwt = (claims) => { const h = Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'k1', typ: 'JWT' })).toString('base64url'); const p = Buffer.from(JSON.stringify(claims)).toString('base64url'); return `${h}.${p}.${crypto.sign('sha256', Buffer.from(h + '.' + p), privateKey).toString('base64url')}`; };

let s;
test.before(async () => {
  idp = http.createServer((req, res) => {
    const u = new URL(req.url, idpUrl);
    if (u.pathname === '/.well-known/openid-configuration') return res.end(JSON.stringify({ issuer: idpUrl, authorization_endpoint: idpUrl + '/authorize', token_endpoint: idpUrl + '/token', jwks_uri: idpUrl + '/jwks' }));
    if (u.pathname === '/jwks') return res.end(JSON.stringify({ keys: [jwk] }));
    if (u.pathname === '/token') { let b = ''; req.on('data', (c) => (b += c)); req.on('end', () => { const f = new URLSearchParams(b); assert.ok(f.get('code_verifier')); res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ id_token: jwt({ iss: idpUrl, aud: 'obs-client', sub: '123', email: nextEmail, email_verified: true, name: 'Test User', nonce: lastNonce, iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 300 }) })); }); return; }
    res.statusCode = 404; res.end();
  });
  await new Promise((r) => idp.listen(0, '127.0.0.1', r));
  idpUrl = `http://127.0.0.1:${idp.address().port}`;
  s = await boot({ OBS_OIDC_ISSUER: idpUrl, OBS_OIDC_CLIENT_ID: 'obs-client', OBS_OIDC_CLIENT_SECRET: 'x', OBS_OIDC_PROVIDER_NAME: 'Google Workspace', OBS_OIDC_ALLOWED_DOMAINS: 'example.com', OBS_OIDC_AUDITOR_EMAILS: 'auditor@example.com' });
});
test.after(async () => { await s.stop(); idp.close(); });

async function ssoLogin(email) {
  nextEmail = email;
  const start = await fetch(s.base + '/auth/oidc/start', { redirect: 'manual' });
  assert.equal(start.status, 302);
  const loc = new URL(start.headers.get('location'));
  assert.equal(loc.searchParams.get('code_challenge_method'), 'S256');
  lastNonce = loc.searchParams.get('nonce');
  const stateCookie = start.headers.get('set-cookie').split(';')[0];
  const cb = await fetch(`${s.base}/auth/oidc/callback?code=abc&state=${loc.searchParams.get('state')}`, { headers: { cookie: stateCookie }, redirect: 'manual' });
  const cookies = cb.headers.getSetCookie().map((c) => c.split(';')[0]).filter((c) => c.startsWith('gtobs_session=') && c.length > 'gtobs_session='.length);
  return { status: cb.status, cookie: cookies[0] };
}

test('SSO: allowed domain signs in as admin', async () => {
  const r = await ssoLogin('tom@example.com');
  assert.equal(r.status, 302); assert.ok(r.cookie);
  const me = await s.api('GET', '/auth/config', null, { cookie: r.cookie });
  assert.equal(me.body.user.subject, 'tom@example.com'); assert.equal(me.body.user.role, 'admin'); assert.equal(me.body.sso.name, 'Google Workspace');
  assert.equal((await s.api('POST', '/api/keys', { name: 'via sso' }, { cookie: r.cookie })).status, 201);
});

test('SSO: auditor is read-only', async () => {
  const r = await ssoLogin('auditor@example.com');
  assert.equal((await s.api('GET', '/api/records', null, { cookie: r.cookie })).status, 200);
  assert.equal((await s.api('GET', '/api/verify', null, { cookie: r.cookie })).status, 200);
  assert.equal((await s.api('POST', '/api/keys', { name: 'nope' }, { cookie: r.cookie })).status, 403);
  assert.equal((await s.api('PUT', '/api/settings', { retentionDays: 5 }, { cookie: r.cookie })).status, 403);
});

test('SSO: other domains are refused and the refusal is audited', async () => {
  const r = await ssoLogin('someone@other.org');
  assert.equal(r.status, 403); assert.equal(r.cookie, undefined);
  assert.ok((await s.admin('GET', '/api/audit')).body.records.some((x) => x.kind === 'login.failed'));
});

test('SSO: forged state is refused', async () => {
  const r = await fetch(`${s.base}/auth/oidc/callback?code=abc&state=forged`, { redirect: 'manual' });
  assert.equal(r.status, 400);
});

test('local break-glass login, session cookie, CSRF and logout', async () => {
  assert.equal((await s.api('POST', '/auth/login', { token: 'wrong' })).status, 401);
  const r = await s.api('POST', '/auth/login', { token: ADMIN });
  assert.equal(r.status, 200);
  const c = r.headers.getSetCookie()[0];
  assert.match(c, /HttpOnly/); assert.match(c, /SameSite=Lax/);
  const cookie = c.split(';')[0];
  assert.equal((await s.api('GET', '/api/overview', null, { cookie })).status, 200);
  assert.equal((await s.api('POST', '/api/keys', { name: 'x' }, { cookie, origin: 'https://evil.example' })).status, 403);
  await s.api('POST', '/auth/logout', null, { cookie });
  assert.equal((await s.api('GET', '/api/overview', null, { cookie })).status, 401);
});

test('plain HTTP through an untrusted proxy is refused (HTTPS required)', async () => {
  const k = (await s.admin('POST', '/api/keys', { name: 'p' })).body.key;
  const r = await s.api('POST', '/v1/ingest', sample('px'), { authorization: 'Bearer ' + k, 'x-forwarded-for': '203.0.113.9' });
  assert.equal(r.status, 426);
  assert.equal((await s.api('GET', '/healthz', null, { 'x-forwarded-for': '203.0.113.9' })).status, 200);
});

test('security headers on the web UI', async () => {
  const r = await fetch(s.base + '/');
  assert.match(r.headers.get('content-security-policy'), /default-src 'self'/);
  assert.equal(r.headers.get('x-frame-options'), 'DENY');
});

test('encryption keys rotate: old data still decrypts', () => {
  const k1 = generateKey('old'); const k2 = generateKey('new');
  const a = makeCipher({ encryptionKeys: k1, requireEncryption: true });
  const ct = a.encrypt('hello');
  const b = makeCipher({ encryptionKeys: `${k2},${k1}`, requireEncryption: true });
  assert.equal(b.decrypt(ct), 'hello'); assert.match(b.encrypt('x'), /^enc:v1:new:/);
  assert.throws(() => makeCipher({ encryptionKeys: k2, requireEncryption: true }).decrypt(ct), /not configured/);
  assert.throws(() => makeCipher({ encryptionKeys: '', requireEncryption: true }), /No encryption key/);
});

// ---- direct TLS: TLS 1.3 only ----
test('direct HTTPS accepts TLS 1.3 and refuses TLS 1.2', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'obs-tls-'));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', path.join(dir, 'key.pem'), '-out', path.join(dir, 'cert.pem'), '-days', '2', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1'], { stdio: 'ignore' });
  const { start } = require('../src/server');
  const t = await start({ DATABASE_URL: process.env.TEST_DATABASE_URL || 'postgres://obs@127.0.0.1:55432/obs_test', OBS_DB_SSLMODE: 'disable', OBS_PORT: '0', OBS_HOST: '127.0.0.1', OBS_ADMIN_TOKEN: ADMIN, OBS_ENCRYPTION_KEYS: require('./helpers').ENC,
    OBS_TLS_CERT: path.join(dir, 'cert.pem'), OBS_TLS_KEY: path.join(dir, 'key.pem'), OBS_PUBLIC_URL: 'https://localhost:0' }, { quiet: true });
  const ca = fs.readFileSync(path.join(dir, 'cert.pem'));
  const connect = (opts) => new Promise((resolve) => { const sock = tls.connect({ host: '127.0.0.1', port: t.port, servername: 'localhost', ca, ...opts }, () => { const v = sock.getProtocol(); sock.end(); resolve(v); }); sock.on('error', (e) => resolve('ERR:' + e.code)); });
  assert.equal(await connect({}), 'TLSv1.3');
  assert.match(await connect({ maxVersion: 'TLSv1.2' }), /^ERR:/);
  // reference client over TLS 1.3, end to end
  const key = (await (await fetch(s.base + '/api/keys', { method: 'POST', headers: { authorization: 'Bearer ' + ADMIN, 'content-type': 'application/json' }, body: JSON.stringify({ name: 'client test' }) })).json()).key;
  const c = new ObsClient({ url: `https://localhost:${t.port}`, apiKey: key, deviceId: 'client-dev', app: { name: 'GT Edge Desktop', version: '4.3.43' }, ca, send: { system: false } });
  const ping = await c.testConnection();
  assert.equal(ping.ok, true); assert.equal(ping.keyName, 'client test');
  assert.equal(c.log('warn', 'disk almost full', { source: 'sysmon' }), false);   // plain logs are off in the client by default
  assert.equal(c.metric('cpu.usage', 5), false);                                    // so are metrics
  assert.equal(c.system({ os: { name: 'Windows' } }), false);                       // user turned system info off
  c.conversation({ conversationId: 'cc-1', turn: 1, actor: 'bo@example.com', model: { id: 'gemma-3-4b', provider: 'Google', engine: 'llamacpp' }, prompt: 'hello', response: 'hi there', promptTokens: 1, completionTokens: 2, ok: true });
  c.killSwitch('activate', { actor: 'bo@example.com', scope: 'all', reason: 'test' });
  c.modelChange('installed', { actor: 'bo@example.com', model: { id: 'gemma-3-4b', provider: 'Google' } });
  c.access('login', { actor: 'bo@example.com', method: 'Local (desktop app)' });
  const r = await c.flush();
  assert.equal(r.sent, 4); assert.equal(r.stored, 4);
  // certificate pinning (self-signed IP/LAN server)
  const fp = new crypto.X509Certificate(ca).fingerprint256;
  const pinned = new ObsClient({ url: `https://127.0.0.1:${t.port}`, apiKey: key, deviceId: 'client-dev', pinSha256: fp });
  assert.equal((await pinned.testConnection()).ok, true);
  const wrongPin = new ObsClient({ url: `https://127.0.0.1:${t.port}`, apiKey: key, deviceId: 'client-dev', pinSha256: 'AA'.repeat(32) });
  await assert.rejects(wrongPin.testConnection(), /pinned fingerprint/);
  const noTrust = new ObsClient({ url: `https://127.0.0.1:${t.port}`, apiKey: key, deviceId: 'client-dev' });
  await assert.rejects(noTrust.testConnection(), /self-signed|certificate/i);
  await t.stop(); fs.rmSync(dir, { recursive: true, force: true });
});

test('reference client refuses http:// and bad keys', () => {
  assert.throws(() => new ObsClient({ url: 'http://obs.example.com', apiKey: 'gtobs_' + 'a'.repeat(43) }), /https/);
  assert.throws(() => new ObsClient({ url: 'https://obs.example.com', apiKey: 'nope' }), /API key/);
});

test('reference client keeps data and backs off when the server is down', async () => {
  const c = new ObsClient({ url: 'https://127.0.0.1:1', apiKey: 'gtobs_' + 'a'.repeat(43), deviceId: 'x' });
  c.conversation({ model: 'm', prompt: 'queued', response: 'x' });
  const r = await c.flush();
  assert.equal(r.sent, 0); assert.ok(r.retryInMs >= 5000); assert.equal(c.status().queued, 1);
});
