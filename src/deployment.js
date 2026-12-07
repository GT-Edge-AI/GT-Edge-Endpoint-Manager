'use strict';
// 0.6.4 (Tom, Dec 7 1:17-1:22 PM): Deployment country lock, host binding and backup watermarks.
//   1. The server suggests a country from its public IP (src/geoip.js). The sysadmin confirms where the server is located
//      and the country and data mode it is locked to, typing the country name to confirm.
//   2. The lock is written ONCE. There is no reset: the API answers 409, and the database refuses UPDATE / DELETE / TRUNCATE
//      (migrations/009_deployment_lock.sql). Changing country means reinstalling with a fresh database.
//   3. The lock binds the server to this host: SHA-256 of the product UUID (or machine ID), signed with the server's
//      Ed25519 key. On every start the server compares it and refuses to run on another host.
//   4. Every backup carries a signed watermark (country, host, server id, time) inside its encryption. A watermarked
//      backup restores only into a server already locked to the same country.
// Limits: this is policy enforcement with an audit trail, not copy protection. Someone with root on the host can change the code.
const crypto = require('crypto');
const fs = require('fs');
const { httpErr } = require('./store');
const R = require('./regions');
const geoip = require('./geoip');

const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');
const SPKI_ED25519 = Buffer.from('302a300506032b6570032100', 'hex');
const pubKey = (b64) => crypto.createPublicKey({ key: Buffer.concat([SPKI_ED25519, Buffer.from(b64, 'base64url')]), format: 'der', type: 'spki' });
// Format constants inside signed bytes and the host ID salt (0.6.4). They are not product names: changing them would
// invalidate every existing lock, watermark and host binding, including on migrated GT Log Server installations.
const lockBytes = (o) => Buffer.from(JSON.stringify({ v: 1, type: 'gt-log-deployment-lock', serverId: o.server_id, country: o.country, mode: o.mode, hostId: o.host_id, hostIdSource: o.host_id_source, lockedBy: o.locked_by, lockedAt: new Date(o.locked_at).toISOString() }), 'utf8');
const wmBytes = (w) => Buffer.from(JSON.stringify({ v: 1, type: 'gt-log-backup-watermark', serverId: w.serverId, country: w.country, mode: w.mode, hostId: w.hostId, createdAt: w.createdAt, backupId: w.backupId }), 'utf8');

// The host identity: the first readable, non-empty file in cfg.hostIdFiles. Only its SHA-256 is kept.
function hostIdentity(files) {
  for (const f of files || []) {
    try { const raw = fs.readFileSync(f, 'utf8').trim(); if (raw && !/^0+(-0+)*$/.test(raw) && raw.length >= 8) return { id: sha256('gt-log-host:' + raw.toLowerCase()), source: f }; } catch (_) {}
  }
  return null;
}
function hostIdFrom(files, source) {
  // the lock is checked against the same source it was made from, when that source is still one of the configured ones
  if (source && (files || []).includes(source)) { const h = hostIdentity([source]); if (h) return h; }
  return hostIdentity(files);
}
function verifyWatermark(w) {
  if (!w || w.v !== 1 || !w.signature || !w.publicKey) return false;
  try { return crypto.verify(null, wmBytes(w), pubKey(w.publicKey), Buffer.from(w.signature, 'base64url')); } catch (_) { return false; }
}

function createDeployment({ cfg, db, store, signer }) {
  let suggestion = null; let suggestedAt = 0;
  const get = async () => db.get('SELECT * FROM deployment_lock WHERE id = 1');
  async function hostCheck(row) {
    row = row === undefined ? await get() : row; if (!row) return { bound: false };
    const h = hostIdFrom(cfg.hostIdFiles, row.host_id_source);
    let signed = false; try { signed = crypto.verify(null, lockBytes(row), pubKey(row.signer_public_key), Buffer.from(row.signature, 'base64url')); } catch (_) {}
    return { bound: true, source: row.host_id_source, matches: !!h && h.id === row.host_id, signed };
  }
  async function suggest(force) {
    if (!force && suggestion && Date.now() - suggestedAt < 10 * 60e3) return suggestion;
    const s = await geoip.suggest(cfg); const c = s.country ? R.country(s.country) : null;
    suggestion = { ...s, countryName: c ? c.name : null, mode: c ? c.mode : null }; suggestedAt = Date.now(); return suggestion;
  }
  async function status({ withLists = true } = {}) {
    const row = await get(); const lock = R.summary(row);
    const out = { ...lock, modes: R.MODES, sources: R.SOURCES, host: await hostCheck(row) };
    if (row) { out.serverId = row.server_id; out.suggestedCountry = row.suggested_country; out.suggestionSource = row.suggestion_source; out.hostIdSource = row.host_id_source; return out; }
    const h = hostIdentity(cfg.hostIdFiles); out.host = { bound: false, readable: !!h, source: h ? h.source : null };
    if (withLists) { out.suggestion = await suggest(); out.countries = R.COUNTRIES.map((c) => ({ code: c.code, name: c.name, mode: c.mode, allowed: R.allowedModes(c.code).map((m) => m.id) })); }
    return out;
  }
  // Audit now, or (while the database is still empty for a restore) park the event and write it after the restore.
  async function recordsEmpty() { return (await db.get('SELECT count(*)::int AS n FROM records')).n === 0; }
  async function auditOrPark(kind, actor, detail, message, park) {
    if (park && await recordsEmpty()) { await db.run('INSERT INTO pending_audit (kind, actor, detail, message) VALUES ($1, $2::jsonb, $3::jsonb, $4)', [kind, JSON.stringify(actor || {}), JSON.stringify(detail || {}), message]); return 'parked'; }
    await store.audit(kind, actor, detail, message); return 'audited';
  }
  async function flushPending() {
    if (await recordsEmpty()) return 0;
    const rows = await db.all('SELECT id, kind, actor, detail, message, created_at FROM pending_audit ORDER BY id');
    for (const r of rows) { await store.audit(r.kind, r.actor, { ...r.detail, happenedAt: new Date(r.created_at).toISOString(), parkedUntilRestore: true }, r.message); await db.run('DELETE FROM pending_audit WHERE id = $1', [r.id]); }
    return rows.length;
  }
  async function lock({ country, mode, confirm, suggested } = {}, actor, { park = false } = {}) {
    if (await get()) throw httpErr(409, 'the deployment country is locked and can never be changed; changing country means reinstalling with a fresh database');
    const c = R.country(country); if (!c) throw httpErr(400, 'pick the country where this server is deployed');
    mode = String(mode || c.mode); if (!R.allowedModes(c.code).some((m) => m.id === mode)) throw httpErr(400, `${R.BY_ID[mode] ? R.BY_ID[mode].label : mode} is not available for ${c.name}`);
    if (String(confirm || '').trim().toLowerCase() !== c.name.toLowerCase()) throw httpErr(400, `type the country name exactly ("${c.name}") to confirm`);
    const h = hostIdentity(cfg.hostIdFiles); if (!h) throw httpErr(400, 'this host ID cannot be read (product UUID or machine ID), so the server cannot be bound to this host. See docs/DEPLOYMENT_LOCK.md');
    const s = await signer();
    const sg = suggestion && suggestion.country ? suggestion : null;
    const row = { server_id: crypto.randomUUID(), country: c.code, country_name: c.name, mode, host_id: h.id, host_id_source: h.source, locked_by: actor.subject, locked_at: new Date(Math.floor(Date.now() / 1000) * 1000) };
    const sig = crypto.sign(null, lockBytes(row), s.privateKey).toString('base64url');
    try {
      await db.run(`INSERT INTO deployment_lock (id, country, country_name, mode, server_id, host_id, host_id_source, signer_public_key, signature, suggested_country, suggestion_source, locked_by, locked_at)
        VALUES (1,$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, [row.country, row.country_name, mode, row.server_id, row.host_id, row.host_id_source, Buffer.from(s.raw).toString('base64url'), sig, sg ? sg.country : (suggested || null), sg ? `${sg.ipSource || ''} / ${sg.countrySource || ''}` : null, row.locked_by, row.locked_at.toISOString()]);
    } catch (e) { if (e.code === '23505') throw httpErr(409, 'the deployment country is locked and can never be changed'); throw e; }
    await auditOrPark('deployment.lock', actor, { country: c.code, countryName: c.name, mode, serverId: row.server_id, hostIdSource: h.source, hostId: h.id, suggestedCountry: sg ? sg.country : null, suggestionSource: sg ? sg.countrySource : null },
      `Locked this server to ${c.name} (${R.BY_ID[mode].label}) and bound it to this host. This can never be changed.`, park);
    return status();
  }
  // Called on every start: refuse to run on another host, or when the lock's signature is broken.
  async function verifyHostOrThrow() {
    const row = await get(); if (!row) return { locked: false };
    const hc = await hostCheck(row);
    if (!hc.signed) { const e = new Error('The deployment lock signature does not verify. The database was changed outside GT Edge Endpoint Manager, so the server will not start.'); e.code = 'DEPLOYMENT_LOCK_INVALID'; throw e; }
    if (!hc.matches) {
      await store.audit('deployment.host_mismatch', { subject: 'server', method: 'system', role: 'admin' }, { serverId: row.server_id, hostIdSource: row.host_id_source }, 'Refused to start: this server is bound to another host').catch(() => {});
      const e = new Error(`This GT Edge Endpoint Manager is bound to the host it was locked on (${row.country_name}, host ID from ${row.host_id_source}) and will not run on this host. A server cannot be moved; install a new one here and restore a backup into it after locking it to ${row.country_name}.`); e.code = 'DEPLOYMENT_HOST_MISMATCH'; throw e;
    }
    return { locked: true, country: row.country, mode: row.mode };
  }
  async function watermark(backupId) {
    const row = await get(); if (!row) return null;
    const s = await signer();
    const w = { v: 1, serverId: row.server_id, country: row.country, countryName: row.country_name, mode: row.mode, hostId: row.host_id, createdAt: new Date().toISOString(), backupId, publicKey: Buffer.from(s.raw).toString('base64url') };
    w.signature = crypto.sign(null, wmBytes(w), s.privateKey).toString('base64url');
    return w;
  }
  // Restore policy. Returns { ok, reason, sameHost }. lockAs: { country, mode, confirm } from `gt-edge-em restore --lock-country`
  // locks a fresh, unlocked target first (the restore needs an empty database, so the web console cannot be used before it).
  async function restoreCheck(manifest, lockAs, actor) {
    let row = await get(); const w = manifest && manifest.watermark;
    if (!row && lockAs && w && verifyWatermark(w)) {
      const c = R.country(lockAs.country);
      if (!c || c.code !== w.country) return { ok: false, reason: `this backup may be restored only to a server located in ${w.countryName || w.country}; --lock-country ${lockAs.country} does not match` };
      await lock({ country: c.code, mode: lockAs.mode || w.mode, confirm: lockAs.confirm }, actor, { park: true }); row = await get();
    }
    if (!w) return row ? { ok: false, reason: `this backup has no country watermark (made before 0.6.4 or before the origin server was locked), and this server is locked to ${row.country_name}. Restore it into a fresh, unlocked server instead, then lock that server.` } : { ok: true, legacy: true };
    if (!verifyWatermark(w)) return { ok: false, reason: 'the backup watermark signature does not verify' };
    if (!row) return { ok: false, reason: `this backup comes from a server locked to ${w.countryName || w.country}. Lock this server to ${w.countryName || w.country} first: gt-edge-em restore <backup> --lock-country ${w.country} --confirm "${w.countryName || w.country}"` };
    if (row.country !== w.country) return { ok: false, reason: `this backup may be restored only to a server located in ${w.countryName || w.country}; this server is locked to ${row.country_name}` };
    return { ok: true, sameHost: row.host_id === w.hostId, keepTargetLock: true };
  }
  return { get, status, lock, suggest, hostCheck, verifyHostOrThrow, watermark, restoreCheck, auditOrPark, flushPending };
}
module.exports = { createDeployment, hostIdentity, verifyWatermark };
