'use strict';
// 0.6.3: certificate fingerprint at /v1/info, encrypted and signed Desktop config files, one-time enrollment,
// single sign-on with admin approval. Format: docs/DESKTOP_CONFIG.md
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const https = require('https');
const crypto = require('crypto');
const { spawnSync } = require('child_process');
const h = require('./helpers');
const { openConfig } = require('../src/desktopconfig');

const hasOpenssl = spawnSync('openssl', ['version']).status === 0;
function req(port, method, p, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const d = body == null ? null : JSON.stringify(body);
    const q = https.request({ host: '127.0.0.1', port, path: p, method, rejectUnauthorized: false, headers: { ...(d ? { 'content-type': 'application/json', 'content-length': Buffer.byteLength(d) } : {}), ...headers } }, (r) => {
      let t = ''; r.on('data', (c) => (t += c)); r.on('end', () => { let j = null; try { j = JSON.parse(t); } catch (_) {} resolve({ status: r.statusCode, body: j, text: t }); });
    });
    q.on('error', reject); q.end(d || undefined);
  });
}

test('Desktop config file: fingerprint, encryption, signature, one-time enrollment, revoke, expiry, audit', { skip: !hasOpenssl && 'openssl not installed' }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'obs-cfg-'));
  const crt = path.join(dir, 'c.pem'); const key = path.join(dir, 'k.pem');
  assert.equal(spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '30', '-subj', '/CN=10.32.1.22', '-addext', 'subjectAltName=IP:10.32.1.22,IP:127.0.0.1', '-keyout', key, '-out', crt]).status, 0);
  const want = new crypto.X509Certificate(fs.readFileSync(crt)).fingerprint256.replace(/:/g, '').toLowerCase();
  const s = await h.boot({ OBS_TLS_CERT: crt, OBS_TLS_KEY: key, OBS_PUBLIC_URL: 'https://10.32.1.22:8088' });
  const A = { authorization: 'Bearer ' + h.ADMIN };
  try {
    // /v1/info shows the public fingerprint
    const info = await req(s.port, 'GET', '/v1/info');
    assert.equal(info.body.tls_sha256, want); assert.match(info.body.tls_subject, /CN=10\.32\.1\.22/); assert.ok(info.body.tls_expires);

    // create a config with a generated passphrase
    const c = await req(s.port, 'POST', '/api/desktop-configs', { label: "Tom's MacBook", days: 7, telemetry: { conversations: false, systemEventLevel: 'error' } }, A);
    assert.equal(c.status, 201, c.text);
    assert.match(c.body.passphrase, /^[a-z2-9]{4}(-[a-z2-9]{4}){5}$/); assert.equal(c.body.fileName, 'GT-Edge-EM-Tom-s-MacBook.gtlogcfg');
    const file = c.body.file; assert.doesNotMatch(file, /gtobs_|gtenr_/, 'no key or token in the clear');
    const f = JSON.parse(file); const hdr = JSON.parse(f.aad);
    assert.equal(f.gtlogcfg, 1); assert.equal(hdr.host, '10.32.1.22'); assert.equal(hdr.port, 8088); assert.equal(hdr.tlsSha256, want);
    assert.deepEqual({ alg: hdr.kdf.alg, N: hdr.kdf.N, r: hdr.kdf.r, p: hdr.kdf.p }, { alg: 'scrypt', N: 131072, r: 8, p: 1 }); assert.equal(hdr.enc.alg, 'A256GCM'); assert.equal(hdr.signer.alg, 'Ed25519');
    assert.equal((await req(s.port, 'GET', '/v1/info')).body.config_signing_key, hdr.signer.keyId);
    const { payload } = await openConfig(file, c.body.passphrase);
    assert.equal(payload.server.ingestUrl, 'https://10.32.1.22:8088/v1/ingest'); assert.equal(payload.server.tlsSha256, want);
    assert.equal(payload.pin.usBusinessApprovedHost, '10.32.1.22'); assert.equal(payload.telemetry.conversations, false); assert.equal(payload.telemetry.systemEventLevel, 'error'); assert.equal(payload.telemetry.accessLogs, true);
    assert.match(payload.enrollment.token, /^gtenr_/); assert.equal(payload.enrollment.url, 'https://10.32.1.22:8088/v1/enroll');
    // wrong passphrase, changed header, changed ciphertext, wrong signer are all refused
    await assert.rejects(openConfig(file, 'not-the-passphrase'), /wrong passphrase/);
    await assert.rejects(openConfig(JSON.stringify({ ...f, aad: f.aad.replace('10.32.1.22', '10.32.1.23') }), c.body.passphrase), /signature/);
    const ct = Buffer.from(f.ct, 'base64url'); ct[5] ^= 1; await assert.rejects(openConfig(JSON.stringify({ ...f, ct: ct.toString('base64url') }), c.body.passphrase), /signature/);
    const other = crypto.generateKeyPairSync('ed25519'); const raw = other.publicKey.export({ format: 'der', type: 'spki' }).subarray(12);
    const forged = { ...hdr, signer: { alg: 'Ed25519', publicKey: raw.toString('base64url'), keyId: crypto.createHash('sha256').update(raw).digest('hex') } };
    await assert.rejects(openConfig(JSON.stringify({ ...f, aad: JSON.stringify(forged) }), c.body.passphrase), /signature/);
    // the token is stored only as a hash
    const rows = await s.sql('SELECT token_hash FROM enrollment_tokens'); assert.ok(!JSON.stringify(rows).includes(payload.enrollment.token));

    // enroll once: get an API key that works; second use refused
    const dev = { id: 'dev-tom-1', name: "Tom's MacBook", hostname: 'toms-mbp', platform: 'darwin', app: { name: 'GT Edge Desktop', version: '4.3.65' } };
    const e1 = await req(s.port, 'POST', '/v1/enroll', { token: payload.enrollment.token, device: dev });
    assert.equal(e1.status, 200, e1.text); assert.match(e1.body.apiKey, /^gtobs_/); assert.equal(e1.body.keyName, "Tom's MacBook");
    const ping = await req(s.port, 'GET', '/v1/ping', null, { authorization: 'Bearer ' + e1.body.apiKey }); assert.equal(ping.status, 200); assert.equal(ping.body.deviceId, 'dev-tom-1');
    const e2 = await req(s.port, 'POST', '/v1/enroll', { token: payload.enrollment.token, device: dev }); assert.equal(e2.status, 401);
    const list = await req(s.port, 'GET', '/api/desktop-configs', null, A); assert.equal(list.body.configs[0].state, 'used'); assert.equal(list.body.tls.sha256, want);

    // own passphrase; revoke before use
    const c2 = await req(s.port, 'POST', '/api/desktop-configs', { label: 'Spare laptop', passphrase: 'correct horse battery staple' }, A); assert.equal(c2.status, 201); assert.equal(c2.body.passphrase, null);
    const p2 = (await openConfig(c2.body.file, 'correct horse battery staple')).payload;
    assert.equal((await req(s.port, 'POST', `/api/desktop-configs/${c2.body.id}/revoke`, {}, A)).status, 200);
    assert.equal((await req(s.port, 'POST', '/v1/enroll', { token: p2.enrollment.token, device: { id: 'x' } })).status, 401);
    assert.equal((await req(s.port, 'POST', '/api/desktop-configs', { label: 'x', passphrase: 'short' }, A)).status, 400);
    // expired
    const c3 = await req(s.port, 'POST', '/api/desktop-configs', { label: 'Old', hours: 1 }, A); const p3 = (await openConfig(c3.body.file, c3.body.passphrase)).payload;
    await s.sql("UPDATE enrollment_tokens SET expires_at = now() - interval '1 minute' WHERE id = $1", [c3.body.id]);
    assert.equal((await req(s.port, 'POST', '/v1/enroll', { token: p3.enrollment.token })).status, 401);
    // only admins can create configs
    assert.equal((await req(s.port, 'POST', '/api/desktop-configs', { label: 'x' })).status, 401);
    // audited, without the token or the passphrase
    const audit = JSON.stringify(await s.sql("SELECT * FROM records WHERE type = 'admin'"));
    for (const a of ['desktop_config.create', 'desktop_config.enroll', 'desktop_config.enroll_failed', 'desktop_config.revoke']) assert.ok(audit.includes(a), a);
    for (const secret of [payload.enrollment.token, c.body.passphrase, e1.body.apiKey, 'correct horse battery staple']) assert.ok(!audit.includes(secret));
  } finally { await s.stop(); }
});

test('single sign-on with approval: the first sign-in asks, an admin approves and picks the role', async () => {
  const s = await h.boot({});
  try {
    const { createAuth } = require('../src/auth'); const { createUsers } = require('../src/users');
    const users = createUsers({ db: s.db, store: s.store });
    const cfg = { ...s.cfg, oidc: { ...s.cfg.oidc, allowedDomains: ['gtedge.ai'], domainRole: 'approval' } };
    const auth = createAuth(s.db, cfg, { users });
    assert.equal(await auth.roleFor('Daniel@GTEdge.ai', { email_verified: true, name: 'Daniel' }), 'pending');
    let u = await users.get('daniel@gtedge.ai'); assert.equal(u.pending, true); assert.equal(u.disabled, true);
    assert.equal(await auth.roleFor('daniel@gtedge.ai', { email_verified: true }), 'pending');   // still waiting, no duplicate
    assert.equal(await auth.roleFor('someone@other.com', { email_verified: true }), null);
    assert.equal(await auth.roleFor('x@gtedge.ai', { email_verified: false }), null);
    await users.update('daniel@gtedge.ai', { role: 'admin', disabled: false }, { subject: 'tom@gtedge.ai', role: 'admin' });
    u = await users.get('daniel@gtedge.ai'); assert.equal(u.pending, false);
    assert.equal(await auth.roleFor('daniel@gtedge.ai', { email_verified: true }), 'admin');
    const audit = JSON.stringify(await s.sql("SELECT * FROM records WHERE type = 'admin'")); assert.ok(audit.includes('user.sso_request'));
  } finally { await s.stop(); }
});
