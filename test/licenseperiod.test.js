'use strict';
// 0.6.7.4 (Tom, Dec 9 2026 9:54 AM): Desktop config license period: start date, end date, Enforce hard stop,
// Give a 30 day grace period; signed and delivered in the config, at enrollment, on every log push and on profile sync.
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


const LP = require('../src/licenseperiod');

test('license period: input rules, old "Valid for" days, grace, last day, signature', () => {
  const now = Date.parse('2026-12-09T15:00:00Z');
  assert.deepEqual(LP.normalize({ days: 7 }, { now }), { startDate: '2026-12-09', endDate: '2026-12-16', hardStop: false, graceDays: 0 });
  assert.deepEqual(LP.normalize({ startDate: '2026-12-09', endDate: '2027-06-30', hardStop: true, grace: true }, { now }), { startDate: '2026-12-09', endDate: '2027-06-30', hardStop: true, graceDays: 30 });
  assert.equal(LP.lastDay({ endDate: '2027-06-30', graceDays: 30 }), '2027-07-30');
  assert.equal(LP.lastDay({ endDate: '2027-06-30', graceDays: 0 }), '2027-06-30');
  assert.throws(() => LP.normalize({ startDate: '2026-12-10', endDate: '2026-12-09' }, { now }), /on or after/);
  assert.throws(() => LP.normalize({ startDate: '2026-11-01', endDate: '2026-12-01' }, { now }), /in the past/);
  assert.throws(() => LP.normalize({ endDate: '2026-02-30' }, { now }), /YYYY-MM-DD/);
  assert.throws(() => LP.normalize({ startDate: '2026-12-09' }, { now }), /end date/);
  assert.throws(() => LP.normalize({ startDate: '2026-12-09', endDate: '2040-01-01' }, { now }), /at most 10 years/);
  const k = crypto.generateKeyPairSync('ed25519'); const raw = k.publicKey.export({ format: 'der', type: 'spki' }).subarray(12);
  const env = LP.sign(LP.document({ startDate: '2026-12-09', endDate: '2027-06-30', hardStop: true, graceDays: 30 }, { configId: 'c1' }), { raw, keyId: 'kid', privateKey: k.privateKey });
  assert.equal(LP.verify(env, raw.toString('base64url')).lastDay, '2027-07-30');
  const forged = { ...env, documentJson: env.documentJson.replace('2027-06-30', '2028-06-30') };
  assert.throws(() => LP.verify(forged, raw.toString('base64url')), /signature/);
  const other = crypto.generateKeyPairSync('ed25519').publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('base64url');
  assert.throws(() => LP.verify(env, other), /signature/);
});

test('Desktop config: start and end date, hard stop, grace; delivered signed at enrollment, on log push and sync; change dates; audit', { skip: !hasOpenssl && 'openssl not installed' }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'obs-lp-'));
  const crt = path.join(dir, 'c.pem'); const key = path.join(dir, 'k.pem');
  assert.equal(spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '30', '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', key, '-out', crt]).status, 0);
  const s = await h.boot({ OBS_TLS_CERT: crt, OBS_TLS_KEY: key, OBS_PUBLIC_URL: 'https://127.0.0.1:8088' });
  const A = { authorization: 'Bearer ' + h.ADMIN };
  try {
    const today = new Date().toISOString().slice(0, 10); const end = LP.addDays(today, 90);
    const c = await req(s.port, 'POST', '/api/desktop-configs', { label: 'Tom Macbook Air', startDate: today, endDate: end, hardStop: true, grace: true }, A);
    assert.equal(c.status, 201, c.text);
    assert.deepEqual(c.body.period, { startDate: today, endDate: end, hardStop: true, graceDays: 30 }); assert.equal(c.body.lastDay, LP.addDays(end, 30));
    const f = JSON.parse(c.body.file); const hdr = JSON.parse(f.aad);
    assert.deepEqual(hdr.license, { startDate: today, endDate: end, hardStop: true, graceDays: 30 });
    assert.ok(Date.parse(hdr.expires) > Date.parse(end + 'T00:00:00Z'), 'the config can be imported until the end date');
    const { payload } = await openConfig(c.body.file, c.body.passphrase);
    const d0 = LP.verify(payload.licensePeriod, hdr.signer.publicKey);   // signed by the config signing key the Desktop trusts
    assert.equal(d0.endDate, end); assert.equal(d0.hardStop, true); assert.equal(d0.graceDays, 30); assert.equal(d0.configId, c.body.id);

    // bad input refused
    assert.equal((await req(s.port, 'POST', '/api/desktop-configs', { label: 'x', startDate: today, endDate: LP.addDays(today, -1) }, A)).status, 400);
    assert.equal((await req(s.port, 'POST', '/api/desktop-configs', { label: 'x', startDate: today, endDate: 'soon' }, A)).status, 400);

    // enroll: the answer carries the period, now bound to the new API key
    const e1 = await req(s.port, 'POST', '/v1/enroll', { token: payload.enrollment.token, device: { id: 'dev-tom-air', hostname: 'tom-air' } });
    assert.equal(e1.status, 200, e1.text);
    const d1 = LP.verify(e1.body.licensePeriod, hdr.signer.publicKey); assert.equal(d1.endDate, end); assert.ok(d1.keyId);
    const K = { authorization: 'Bearer ' + e1.body.apiKey };

    // every log push answer, the profile sync and ping carry it
    const ing = await req(s.port, 'POST', '/v1/ingest', { device: { id: 'dev-tom-air' }, logs: [{ level: 'warn', message: 'final log push test' }] }, K);
    assert.ok(ing.body && ing.body.licensePeriod, ing.text); assert.equal(LP.verify(ing.body.licensePeriod, hdr.signer.publicKey).endDate, end);
    const prof = await req(s.port, 'GET', '/v1/profile', null, K);
    if (prof.status === 200) assert.equal(LP.verify(prof.body.licensePeriod, hdr.signer.publicKey).endDate, end);
    assert.equal(LP.verify((await req(s.port, 'GET', '/v1/ping', null, K)).body.licensePeriod, hdr.signer.publicKey).endDate, end);

    // the console list shows the dates and what happens at the end
    const list = await req(s.port, 'GET', '/api/desktop-configs', null, A);
    const row = list.body.configs.find((x) => x.id === c.body.id); assert.deepEqual(row.period, { startDate: today, endDate: end, hardStop: true, graceDays: 30 }); assert.equal(row.state, 'used');

    // change dates on a connected Desktop: newer signed period on the next push; grace off
    const end2 = LP.addDays(today, 10);
    const ch = await req(s.port, 'PUT', `/api/desktop-configs/${c.body.id}/period`, { endDate: end2, hardStop: true, grace: false }, A);
    assert.equal(ch.status, 200, ch.text); assert.equal(ch.body.lastDay, end2);
    const ing2 = await req(s.port, 'POST', '/v1/ingest', { device: { id: 'dev-tom-air' }, logs: [{ level: 'warn', message: 'after change' }] }, K);
    const d2 = LP.verify(ing2.body.licensePeriod, hdr.signer.publicKey); assert.equal(d2.endDate, end2); assert.equal(d2.graceDays, 0); assert.ok(d2.issuedAt > d1.issuedAt);
    assert.equal((await req(s.port, 'PUT', `/api/desktop-configs/${c.body.id}/period`, { endDate: end2 })).status, 401, 'admins only');

    // a rotated key keeps the period
    const keyId = d1.keyId; const rot = await req(s.port, 'POST', `/api/keys/${keyId}/rotate`, {}, A);
    if (rot.status === 200 || rot.status === 201) { const nk = rot.body.key; const p3 = await req(s.port, 'GET', '/v1/ping', null, { authorization: 'Bearer ' + nk }); assert.equal(LP.verify(p3.body.licensePeriod, hdr.signer.publicKey).endDate, end2); }

    // an older-style config ("Valid for" 7 days) still works: start today, end in 7 days, no hard stop
    const old = await req(s.port, 'POST', '/api/desktop-configs', { label: 'Old console', days: 7 }, A);
    assert.equal(old.status, 201, old.text); assert.deepEqual(old.body.period, { startDate: today, endDate: LP.addDays(today, 7), hardStop: false, graceDays: 0 });

    // a key with no config (made by hand) has no period: the Desktop stays unlimited
    const hk = await req(s.port, 'POST', '/api/keys', { name: 'by hand' }, A);
    if (hk.status === 201 || hk.status === 200) assert.equal((await req(s.port, 'GET', '/v1/ping', null, { authorization: 'Bearer ' + hk.body.key })).body.licensePeriod, undefined);

    const audit = JSON.stringify(await s.sql("SELECT * FROM records WHERE type = 'admin'"));
    assert.ok(audit.includes('desktop_config.period')); assert.ok(audit.includes('hard stop'));
  } finally { await s.stop(); }
});

test('migration 026: existing "Valid for" configs become start = created day, end = expiry day, no hard stop', async () => {
  const s = await h.boot({ OBS_PUBLIC_URL: 'https://em.example.test' });
  try {
    await s.sql("INSERT INTO enrollment_tokens (id, token_hash, label, created_at, expires_at) VALUES ('old1', 'h-old1', 'Old', '2026-11-01T10:00:00Z', '2026-11-08T10:00:00Z')");
    await s.sql("UPDATE enrollment_tokens SET start_date = NULL, end_date = NULL WHERE id = 'old1'");
    const sql = fs.readFileSync(path.join(__dirname, '..', 'migrations', '026_desktop_license_period.sql'), 'utf8');
    for (const st of sql.split(/;\s*\n/).map((x) => x.replace(/--.*$/gm, '').trim()).filter(Boolean)) await s.sql(st);   // idempotent re-run
    const [r] = await s.sql("SELECT start_date::text AS s, end_date::text AS e, hard_stop, grace_days FROM enrollment_tokens WHERE id = 'old1'");
    assert.deepEqual(r, { s: '2026-11-01', e: '2026-11-08', hard_stop: false, grace_days: 0 });
  } finally { await s.stop(); }
});
