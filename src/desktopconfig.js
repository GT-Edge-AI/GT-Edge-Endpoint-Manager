'use strict';
// Encrypted, signed GT Edge Desktop config files and one-time enrollment (0.6.3). Format: docs/DESKTOP_CONFIG.md.
// The file carries no API key: it carries a one-time enrollment token that Desktop exchanges for its own key at
// POST /v1/enroll. Encryption: scrypt (N=2^17, r=8, p=1) + AES-256-GCM with a passphrase the admin sets or generates.
// Signature: Ed25519 with a server signing key (created on first use, private key kept encrypted with the master key).
const crypto = require('crypto');
const fs = require('fs');
const { httpErr } = require('./store');
const SEND = require('./sendlock');
const ALLOW = require('./allowlist');
const LP = require('./licenseperiod');

const b64u = (b) => Buffer.from(b).toString('base64url');
const SPKI_ED25519 = Buffer.from('302a300506032b6570032100', 'hex');
const KDF = { alg: 'scrypt', N: 131072, r: 8, p: 1, dkLen: 32 };
const LEVELS = ['debug', 'info', 'warn', 'error'];
const DEFAULT_TELEMETRY = { enabled: true, conversations: true, systemEvents: true, systemEventLevel: 'warn', accessLogs: true, modelChanges: true };
const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');

// Leaf certificate of the HTTPS listener (IP / LAN mode). null behind the Cloudflare Tunnel (publicly trusted certificate).
function tlsInfo(cfg) {
  if (!cfg.tlsCert) return null;
  try {
    const c = new crypto.X509Certificate(fs.readFileSync(cfg.tlsCert));
    return { sha256: c.fingerprint256.replace(/:/g, '').toLowerCase(), subject: c.subject.replace(/\n/g, ', '), expires: new Date(c.validTo).toISOString(), altNames: c.subjectAltName || '' };
  } catch (_) { return null; }
}
const groupFp = (hex) => (hex ? hex.toUpperCase().match(/.{2}/g).join(':') : '');

function scryptKey(passphrase, salt, k = KDF) {
  return new Promise((res, rej) => crypto.scrypt(Buffer.from(String(passphrase).normalize('NFC'), 'utf8'), salt, k.dkLen || 32, { N: k.N, r: k.r, p: k.p, maxmem: 256 * 1024 * 1024 }, (e, d) => (e ? rej(e) : res(d))));
}
// File format v1 identifiers (GTLOGCFG1, gtlogcfg, gt-log-desktop-config, .gtlogcfg) are protocol constants that GT Edge
// Desktop 4.3.65+ checks when it imports a config (src/lib/obs-pair.js). They stay as they are in 0.6.5 so that Desktop
// apps in the field can import configs from this server; a v2 format with new identifiers needs a Desktop release first.
function signedBytes(aad, ct) { return Buffer.concat([Buffer.from('GTLOGCFG1', 'utf8'), Buffer.from([0]), Buffer.from(aad, 'utf8'), Buffer.from([0]), ct]); }

// Reference reader, used by the tests and usable by Desktop as the specification in code.
async function openConfig(text, passphrase, { now = Date.now() } = {}) {
  const f = typeof text === 'string' ? JSON.parse(text) : text;
  if (f.gtlogcfg !== 1) throw new Error('unsupported config version');
  const h = JSON.parse(f.aad); const raw = Buffer.from(h.signer.publicKey, 'base64url'); const ct = Buffer.from(f.ct, 'base64url');
  if (raw.length !== 32 || sha256(raw) !== h.signer.keyId) throw new Error('signer key id does not match');
  const pub = crypto.createPublicKey({ key: Buffer.concat([SPKI_ED25519, raw]), format: 'der', type: 'spki' });
  if (!crypto.verify(null, signedBytes(f.aad, ct), pub, Buffer.from(f.sig, 'base64url'))) throw new Error('bad signature');
  const k = h.kdf; if (k.alg !== 'scrypt' || k.N > 2 ** 20 || k.N < 2 ** 14 || k.r > 16 || k.p > 4) throw new Error('unsupported key derivation parameters');
  const key = await scryptKey(passphrase, Buffer.from(k.salt, 'base64url'), k);
  const d = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(h.enc.iv, 'base64url')); d.setAAD(Buffer.from(f.aad, 'utf8')); d.setAuthTag(ct.subarray(ct.length - 16));
  let plain; try { plain = Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]); } catch (_) { throw new Error('wrong passphrase, or the file was changed'); }
  const p = JSON.parse(plain.toString('utf8'));
  if (p.signerKeyId !== h.signer.keyId || p.server.host !== h.host || p.server.port !== h.port || (p.server.tlsSha256 || null) !== (h.tlsSha256 || null)) throw new Error('header and contents do not match');
  if (now >= Date.parse(h.expires)) throw new Error('this config has expired');
  return { header: h, payload: p };
}

function createDesktopConfigs({ cfg, db, store, cipher }) {
  let signer = null;
  async function signingKey() {
    if (signer) return signer;
    const row = await db.get("SELECT value FROM settings WHERE key = 'config_signing'");
    let v = row && row.value;
    if (!v || !v.priv) {
      if (!cipher || !cipher.enabled) throw httpErr(400, 'the server master key is not configured, so a signing key cannot be stored');
      const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
      const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(12);
      v = { pub: b64u(raw), priv: cipher.encrypt(privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64')), created: new Date().toISOString() };
      await db.run("INSERT INTO settings (key, value) VALUES ('config_signing', $1::jsonb) ON CONFLICT (key) DO NOTHING", [JSON.stringify(v)]);
      v = (await db.get("SELECT value FROM settings WHERE key = 'config_signing'")).value;   // another process may have won the race
      const sysA = { subject: 'server', method: 'system', role: 'admin' }; const det = { keyId: sha256(Buffer.from(v.pub, 'base64url')) };
      // 0.6.4: a fresh database waiting for a restore must stay empty, so the event is parked and written after the restore
      if ((await db.get('SELECT count(*)::int AS n FROM records')).n === 0 && await db.get("SELECT to_regclass('pending_audit') AS t").then((r) => r && r.t)) await db.run('INSERT INTO pending_audit (kind, actor, detail, message) VALUES ($1, $2::jsonb, $3::jsonb, $4)', ['desktop_config.signing_key', JSON.stringify(sysA), JSON.stringify(det), 'Created the server signing key']);
      else await store.audit('desktop_config.signing_key', sysA, det, 'Created the server signing key');
    }
    const raw = Buffer.from(v.pub, 'base64url');
    signer = { raw, keyId: sha256(raw), privateKey: crypto.createPrivateKey({ key: Buffer.from(cipher.decrypt(v.priv), 'base64'), format: 'der', type: 'pkcs8' }) };
    return signer;
  }
  async function signingKeyId() { try { const r = await db.get("SELECT value FROM settings WHERE key = 'config_signing'"); return r && r.value && r.value.pub ? sha256(Buffer.from(r.value.pub, 'base64url')) : null; } catch (_) { return null; } }

  function telemetryFrom(t = {}) {
    const o = { ...DEFAULT_TELEMETRY };
    for (const k of ['enabled', 'conversations', 'systemEvents', 'accessLogs', 'modelChanges']) if (t[k] !== undefined) o[k] = !!t[k];
    if (t.systemEventLevel !== undefined) { if (!LEVELS.includes(t.systemEventLevel)) throw httpErr(400, 'systemEventLevel must be debug, info, warn or error'); o.systemEventLevel = t.systemEventLevel; }
    return o;
  }
  const genPassphrase = () => { const a = 'abcdefghjkmnpqrstuvwxyz23456789'; const b = crypto.randomBytes(24); let s = ''; for (let i = 0; i < 24; i++) s += a[b[i] % a.length]; return s.match(/.{4}/g).join('-'); };

  // 0.6.4: the country and data mode this server is locked to, so Desktop can switch to the same data mode
  async function deploymentInfo() {
    let r = null; try { r = await db.get('SELECT country, country_name, mode, locked_at, server_id FROM deployment_lock WHERE id = 1'); } catch (_) {}
    if (!r) return { locked: false };
    return { locked: true, country: r.country, countryName: r.country_name, mode: r.mode, modeLabel: (require('./regions').BY_ID[r.mode] || {}).label, lockedAt: new Date(r.locked_at).toISOString(), serverId: r.server_id, region: r.mode, isEu: r.mode === 'eu' };
  }
  async function create({ label, passphrase, hours, days, startDate, endDate, hardStop, grace, graceDays, telemetry, profileId, send: sendIn, requireSend, allow: allowIn } = {}, actor) {
    label = String(label || '').trim().slice(0, 120); if (!label) throw httpErr(400, 'enter who or which computer this config is for');
    let generated = false; if (!passphrase) { passphrase = genPassphrase(); generated = true; }
    passphrase = String(passphrase); if (passphrase.length < 12) throw httpErr(400, 'the passphrase must be at least 12 characters'); if (passphrase.length > 200) throw httpErr(400, 'the passphrase is too long');
    // 0.6.7.4 (Tom, Dec 9): "Valid for" became the license period of the Desktop: start date, end date, hard stop, 30 day grace.
    // The config can be imported (once) until the end of the end date. Older callers that send days or hours still work.
    const period = LP.normalize(endDate || days !== undefined || hours !== undefined ? { startDate, endDate, hardStop, grace, graceDays, days, hours } : { days: 7, hardStop, grace, graceDays });
    let prof = null;   // 0.6.5: an endpoint profile travels signed inside the config, and the enrolled key is assigned to it
    if (profileId) { prof = await db.get('SELECT id, name, version, profile, document, signature FROM endpoint_profiles WHERE id = $1 AND archived_at IS NULL', [profileId]); if (!prof) throw httpErr(404, 'no such endpoint profile'); }
    const tele0 = prof ? telemetryFrom({ enabled: prof.profile.telemetry.enabled, conversations: prof.profile.telemetry.conversations, systemEvents: prof.profile.telemetry.systemEvents, accessLogs: prof.profile.telemetry.accessLogs, modelChanges: prof.profile.telemetry.modelChanges, systemEventLevel: prof.profile.telemetry.level }) : telemetryFrom(telemetry);
    // 0.6.6: required / locked sending. The strictest of the config and its profile wins; required forces Send telemetry and Conversations on.
    const send = SEND.merge(SEND.normalize(sendIn !== undefined ? sendIn : requireSend), prof ? SEND.read(prof.profile) : null);
    const tele = SEND.enforce(tele0, send, 'this config');
    // 0.6.7: the allow list comes from the profile when there is one (profiles are re-delivered on every sync); otherwise from this config. Off by default.
    if (prof && allowIn !== undefined) throw httpErr(400, 'this config uses an endpoint profile; set the allow list in the profile');
    const allow = prof ? ALLOW.normalize(prof.profile.allow) : ALLOW.normalize(allowIn, { isBlocked: require('./profiles').isBlocked });
    const u = new URL(cfg.publicUrl); const port = Number(u.port || 443); const host = u.hostname.replace(/^\[|\]$/g, '');
    const tls = tlsInfo(cfg); const s = await signingKey();
    const created = new Date(); const expires = LP.importUntil(period);
    const token = 'gtenr_' + crypto.randomBytes(32).toString('base64url'); const id = crypto.randomUUID();
    await db.run('INSERT INTO enrollment_tokens (id, token_hash, label, telemetry, created_by, expires_at, profile_id, send, allow, start_date, end_date, hard_stop, grace_days, period_issued_at) VALUES ($1,$2,$3,$4::jsonb,$5,$6,$7,$8::jsonb,$9::jsonb,$10,$11,$12,$13,$14)', [id, sha256(token), label, JSON.stringify(tele), actor.subject, expires.toISOString(), prof ? prof.id : null, JSON.stringify(send), JSON.stringify(allow), period.startDate, period.endDate, period.hardStop, period.graceDays, created.toISOString()]);
    const licensePeriod = LP.sign(LP.document(period, { configId: id, label, issuedAt: created }), s);
    const salt = crypto.randomBytes(16); const iv = crypto.randomBytes(12);
    const header = { type: 'gt-log-desktop-config', created: created.toISOString(), expires: expires.toISOString(), host, port, label,
      kdf: { ...KDF, salt: b64u(salt) }, enc: { alg: 'A256GCM', iv: b64u(iv) }, signer: { alg: 'Ed25519', publicKey: b64u(s.raw), keyId: s.keyId }, tlsSha256: tls ? tls.sha256 : null };
    if (allow.enabled) header.allow = { enabled: true, locked: allow.locked };   // informational; the payload is authoritative
    header.license = { startDate: period.startDate, endDate: period.endDate, hardStop: period.hardStop, graceDays: period.graceDays };   // informational, for the confirm screen
    if (send.locked) header.send = { required: send.required, locked: send.locked };   // informational, for the confirm screen; the payload is authoritative
    const aad = JSON.stringify(header);
    const payload = { type: 'gt-log-desktop-config', v: 1, signerKeyId: s.keyId,
      server: { url: cfg.publicUrl, ingestUrl: cfg.publicUrl + '/v1/ingest', host, port, tlsSha256: tls ? tls.sha256 : null, tlsSubject: tls ? tls.subject : null, tlsExpires: tls ? tls.expires : null },
      pin: { usBusinessApprovedHost: host, reason: 'GT Edge Endpoint Manager telemetry (config file)' },
      enrollment: { url: cfg.publicUrl + '/v1/enroll', token, expires: expires.toISOString() }, telemetry: tele, send, allow, label, deployment: await deploymentInfo(), profile: prof ? require('./profiles').profileEnvelope(prof.document, prof.signature) : null, profileUrl: cfg.publicUrl + '/v1/profile', licensePeriod };
    const key = await scryptKey(passphrase, salt);
    const c = crypto.createCipheriv('aes-256-gcm', key, iv); c.setAAD(Buffer.from(aad, 'utf8'));
    const ct = Buffer.concat([c.update(Buffer.from(JSON.stringify(payload), 'utf8')), c.final(), c.getAuthTag()]);
    const sig = crypto.sign(null, signedBytes(aad, ct), s.privateKey);
    const file = JSON.stringify({ gtlogcfg: 1, aad, ct: b64u(ct), sig: b64u(sig) });
    await store.audit('desktop_config.create', actor, { id, label, expires: expires.toISOString(), period, telemetry: tele, send, allow, signerKeyId: s.keyId, tlsSha256: header.tlsSha256, profileId: prof ? prof.id : null, profileVersion: prof ? prof.version : null }, `Created a Desktop config for "${label}" (license ${period.startDate} to ${period.endDate}${period.hardStop ? ', hard stop' : ''}${period.graceDays ? ', 30 day grace period' : ''})`);
    const fileName = 'GT-Edge-EM-' + (label.replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '') || 'desktop') + '.gtlogcfg';
    return { id, label, expires: expires.toISOString(), period, lastDay: LP.lastDay(period), fileName, file, passphrase: generated ? passphrase : null, passphraseGenerated: generated, signerKeyId: s.keyId, tlsSha256: header.tlsSha256 };
  }
  async function list() {
    return (await db.all('SELECT id, label, telemetry, created_at, created_by, expires_at, used_at, used_ip, device_id, key_id, revoked_at, revoked_by, start_date::text AS start_date, end_date::text AS end_date, hard_stop, grace_days, period_issued_at FROM enrollment_tokens ORDER BY created_at DESC LIMIT 200'))
      .map((r) => ({ ...r, period: LP.fromRow(r), lastDay: r.start_date ? LP.lastDay(LP.fromRow(r)) : null, state: r.revoked_at ? 'revoked' : r.used_at ? 'used' : new Date(r.expires_at) <= new Date() ? 'expired' : 'waiting' }));
  }
  async function revoke(id, actor) {
    const r = await db.get('SELECT id, label, used_at, revoked_at FROM enrollment_tokens WHERE id = $1', [id]); if (!r) throw httpErr(404, 'no such Desktop config');
    if (r.used_at) throw httpErr(409, 'this config was already used; revoke the API key it created under API keys instead');
    if (!r.revoked_at) { await db.run('UPDATE enrollment_tokens SET revoked_at = now(), revoked_by = $2 WHERE id = $1', [id, actor.subject]); await store.audit('desktop_config.revoke', actor, { id, label: r.label }, `Revoked the Desktop config for "${r.label}"`); }
    return { ok: true };
  }
  const BAD = 'this enrollment token is not valid, was already used, was revoked or has expired';
  async function enroll({ token, device } = {}, ip) {
    if (typeof token !== 'string' || !/^gtenr_[A-Za-z0-9_-]{20,100}$/.test(token)) throw httpErr(400, 'token is required');
    const dev = { ...(device && typeof device === 'object' ? device : {}) };
    dev.id = typeof dev.id === 'string' && /^[A-Za-z0-9._:@-]{1,128}$/.test(dev.id) ? dev.id : null;
    // single use: the UPDATE only succeeds for a waiting token, so two parallel requests cannot both enroll
    const row = await db.get('UPDATE enrollment_tokens SET used_at = now(), used_ip = $2, device_id = $3 WHERE token_hash = $1 AND used_at IS NULL AND revoked_at IS NULL AND expires_at > now() RETURNING id, label, profile_id, send, allow', [sha256(token), String(ip || '').slice(0, 64), dev.id ? String(dev.id).slice(0, 128) : null]);
    if (!row) {
      const known = await db.get('SELECT id, label FROM enrollment_tokens WHERE token_hash = $1', [sha256(token)]);
      await store.audit('desktop_config.enroll_failed', { subject: 'enrollment', method: 'token', ip }, { id: known ? known.id : null, label: known ? known.label : null, ip }, known ? `Refused a Desktop enrollment for "${known.label}" (already used, revoked or expired)` : 'Refused a Desktop enrollment with an unknown token');
      throw httpErr(401, BAD);
    }
    const actor = { subject: 'enrollment:' + row.id, method: 'enrollment', role: 'admin', ip };
    const k = await store.createKey({ name: row.label, deviceId: dev.id, note: `Enrolled from a Desktop config${dev.hostname ? ' on ' + String(dev.hostname).slice(0, 80) : ''}` }, actor);
    await db.run('UPDATE enrollment_tokens SET key_id = $2 WHERE id = $1', [row.id, k.id]);
    const licensePeriod = await issuePeriod(row.id, k.id);
    if (row.profile_id) await db.run('UPDATE api_keys SET profile_id = $2 WHERE id = $1', [k.id, row.profile_id]);
    await store.audit('desktop_config.enroll', actor, { id: row.id, label: row.label, keyId: k.id, deviceId: dev.id || null, hostname: dev.hostname || null, app: dev.app || null }, `Desktop "${row.label}" enrolled with its config file and received API key ${k.prefix}…`);
    let profile = null; let allow = ALLOW.normalize(row.allow || undefined); if (row.profile_id) { const p = await db.get('SELECT document, signature, profile FROM endpoint_profiles WHERE id = $1 AND archived_at IS NULL', [row.profile_id]); if (p) { profile = require('./profiles').profileEnvelope(p.document, p.signature); allow = ALLOW.normalize(p.profile && p.profile.allow); } }
    return { ok: true, apiKey: k.key, keyName: k.name, ingestUrl: cfg.publicUrl + '/v1/ingest', profileUrl: cfg.publicUrl + '/v1/profile', profile, send: SEND.normalize(row.send), allow, serverTime: new Date().toISOString(), licensePeriod };
  }
  // 0.6.7.4: sign the config's license period for its enrolled API key and keep it on the key (re-delivered on every push and sync)
  async function issuePeriod(configId, keyId) {
    const r = await db.get('SELECT id, label, start_date::text AS start_date, end_date::text AS end_date, hard_stop, grace_days FROM enrollment_tokens WHERE id = $1', [configId]);
    const p = LP.fromRow(r); if (!p || !keyId) return null;
    const env = LP.sign(LP.document(p, { configId, keyId, label: r.label, issuedAt: new Date() }), await signingKey());
    await db.run('UPDATE api_keys SET license_period = $2::jsonb WHERE id = $1', [keyId, JSON.stringify(env)]);
    return env;
  }
  // Change the period of a config (waiting or already connected). A connected Desktop gets it on its next log push or sync.
  async function setPeriod(id, b = {}, actor) {
    const r = await db.get('SELECT id, label, used_at, revoked_at, key_id, start_date::text AS start_date FROM enrollment_tokens WHERE id = $1', [id]); if (!r) throw httpErr(404, 'no such Desktop config');
    if (r.revoked_at) throw httpErr(409, 'this config was revoked');
    const p = LP.normalize({ startDate: b.startDate || r.start_date, endDate: b.endDate, hardStop: b.hardStop, grace: b.grace, graceDays: b.graceDays }, { allowPast: true });
    await db.run('UPDATE enrollment_tokens SET start_date = $2, end_date = $3, hard_stop = $4, grace_days = $5, period_issued_at = now()' + (r.used_at ? '' : ', expires_at = $6') + ' WHERE id = $1', r.used_at ? [id, p.startDate, p.endDate, p.hardStop, p.graceDays] : [id, p.startDate, p.endDate, p.hardStop, p.graceDays, LP.importUntil(p).toISOString()]);
    let key = r.key_id; if (key) { const k = await db.get('SELECT id, rotated_to FROM api_keys WHERE id = $1', [key]); let guard = 0; let cur = k; while (cur && cur.rotated_to && guard++ < 50) cur = await db.get('SELECT id, rotated_to FROM api_keys WHERE id = $1', [cur.rotated_to]); key = cur ? cur.id : null; }
    if (key) await issuePeriod(id, key);
    await store.audit('desktop_config.period', actor, { id, label: r.label, period: p, keyId: key || null }, `Changed the license period for "${r.label}" to ${p.startDate} to ${p.endDate}${p.hardStop ? ', hard stop' : ''}${p.graceDays ? ', 30 day grace period' : ''}`);
    return { ok: true, id, period: p, lastDay: LP.lastDay(p), delivered: key ? 'on the next log push or profile sync' : 'when the config is imported' };
  }
  async function periodForKey(keyId) { try { const r = await db.get('SELECT license_period FROM api_keys WHERE id = $1', [keyId]); return (r && r.license_period) || null; } catch (_) { return null; } }
  return { create, list, revoke, enroll, setPeriod, periodForKey, issuePeriod, signingKey, signingKeyId, tlsInfo: () => tlsInfo(cfg) };
}
module.exports = { createDesktopConfigs, openConfig, tlsInfo, groupFp, DEFAULT_TELEMETRY };
