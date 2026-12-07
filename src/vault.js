'use strict';
// Server-side encryption of everything the server writes to object storage (envelope encryption).
//
//   master key  (OBS_ENCRYPTION_KEYS, held outside the database; installer-generated)
//     └─ wraps ─> storage data keys (32 random bytes each, table storage_keys, AES-256-GCM wrapped)
//                   └─ encrypt ─> archive Parquet files (Parquet modular encryption, AES-GCM, footer and all columns)
//                                 Iceberg manifests, manifest lists and table metadata (whole-file AES-256-GCM, below)
//
// The active storage key encrypts new files; rotating creates a new active key and retires the old one, which stays
// available to read older files. Re-wrapping re-encrypts the stored data keys under the current master key after the
// master key is rotated. Key material is never logged, written to the audit log or returned by the API.
const crypto = require('crypto');
const { httpErr } = require('./store');

const MAGIC = Buffer.from('GTE1');
const SYS = { subject: 'key-manager', method: 'system', role: 'admin' };

function createVault({ db, cipher, store }) {
  const cache = new Map();
  const available = () => !!cipher.enabled;
  const newKid = () => 'sk' + new Date().toISOString().slice(0, 10).replace(/-/g, '') + crypto.randomBytes(3).toString('hex');

  async function settings() {
    const r = await db.get("SELECT value FROM settings WHERE key = 'encryption'");
    return { autoRotateDays: 90, ...(r ? r.value : {}) };
  }
  async function putSettings(patch, actor) {
    const cur = await settings(); const next = { ...cur };
    if (patch.autoRotateDays != null) { const d = Number(patch.autoRotateDays); if (!Number.isInteger(d) || d < 0 || d > 3650) throw httpErr(400, 'automatic rotation must be 0 (off) or 1 to 3650 days'); next.autoRotateDays = d; }
    await db.run("INSERT INTO settings (key, value) VALUES ('encryption', $1::jsonb) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value", [JSON.stringify(next)]);
    await store.audit('storage_key.settings', actor, { from: cur, to: next }, next.autoRotateDays ? `Storage keys rotate automatically every ${next.autoRotateDays} days` : 'Automatic storage key rotation turned off');
    return next;
  }
  function unwrap(row) {
    if (cache.has(row.kid)) return cache.get(row.kid);
    let key;
    try { key = Buffer.from(cipher.decrypt(row.wrapped), 'base64'); } catch (e) { throw httpErr(500, `storage key ${row.kid} cannot be unwrapped: the master key "${row.master_kid}" is not configured on this server`); }
    if (key.length !== 32) throw httpErr(500, `storage key ${row.kid} is damaged`);
    cache.set(row.kid, key); return key;
  }
  async function load(kid) {
    if (cache.has(kid)) return cache.get(kid);
    const row = await db.get('SELECT * FROM storage_keys WHERE kid = $1', [kid]);
    if (!row) throw httpErr(500, `storage key ${kid} is not known to this server`);
    return unwrap(row);
  }
  async function create(actor, reason, t = db) {
    if (!available()) throw httpErr(400, 'the server master key is not configured (OBS_ENCRYPTION_KEYS), so storage encryption keys cannot be created');
    const kid = newKid(); const key = crypto.randomBytes(32);
    await t.run('INSERT INTO storage_keys (kid, wrapped, master_kid, created_by) VALUES ($1,$2,$3,$4)', [kid, cipher.encrypt(key.toString('base64')), cipher.activeKid, actor.subject]);
    cache.set(kid, key);
    return kid;
  }
  // The key that encrypts new files; created on first use, rotated automatically when older than autoRotateDays.
  async function active() {
    let row = await db.get('SELECT * FROM storage_keys WHERE retired_at IS NULL ORDER BY created_at DESC LIMIT 1');
    if (row) {
      const s = await settings();
      if (s.autoRotateDays && Date.now() - new Date(row.created_at) > s.autoRotateDays * 86400e3) { await rotate(SYS, 'automatic rotation'); row = null; }
    }
    if (!row) {
      await db.tx(async (t) => {
        await t.get('SELECT pg_advisory_xact_lock(727004)');
        if (await t.get('SELECT kid FROM storage_keys WHERE retired_at IS NULL LIMIT 1')) return;
        const kid = await create(SYS, 'first key', t);
        await store.audit('storage_key.create', SYS, { kid, masterKeyId: cipher.activeKid, reason: 'first storage key' }, `Created storage encryption key ${kid}`);
      });
      row = await db.get('SELECT * FROM storage_keys WHERE retired_at IS NULL ORDER BY created_at DESC LIMIT 1');
    }
    return { kid: row.kid, key: unwrap(row) };
  }
  async function rotate(actor, reason = 'rotation requested') {
    let from = null; let to = null;
    await db.tx(async (t) => {
      await t.get('SELECT pg_advisory_xact_lock(727004)');
      const cur = await t.get('SELECT kid FROM storage_keys WHERE retired_at IS NULL ORDER BY created_at DESC LIMIT 1');
      from = cur ? cur.kid : null;
      await t.run('UPDATE storage_keys SET retired_at = now() WHERE retired_at IS NULL');
      to = await create(actor, reason, t);
    });
    await store.audit('storage_key.rotate', actor, { from, to, masterKeyId: cipher.activeKid, reason }, `Rotated the storage encryption key${from ? ` from ${from}` : ''} to ${to}`);
    return { ok: true, from, to };
  }
  // After the master key is rotated: wrap every storage key with the current master key.
  async function rewrap(actor) {
    if (!available()) throw httpErr(400, 'the server master key is not configured');
    const rows = await db.all('SELECT * FROM storage_keys WHERE master_kid <> $1', [cipher.activeKid]);
    for (const r of rows) { const key = unwrap(r); await db.run('UPDATE storage_keys SET wrapped = $1, master_kid = $2 WHERE kid = $3', [cipher.encrypt(key.toString('base64')), cipher.activeKid, r.kid]); }
    await store.audit('storage_key.rewrap', actor, { rewrapped: rows.length, masterKeyId: cipher.activeKid }, `Re-wrapped ${rows.length} storage key(s) with master key ${cipher.activeKid}`);
    return { ok: true, rewrapped: rows.length, masterKeyId: cipher.activeKid };
  }
  async function list() {
    const rows = await db.all(`SELECT k.kid, k.master_kid, k.created_at, k.created_by, k.retired_at, count(f.path)::int AS files, coalesce(sum(f.record_count),0)::bigint AS records
      FROM storage_keys k LEFT JOIN lake_files f ON f.key_id = k.kid GROUP BY k.kid ORDER BY k.created_at DESC`);
    return rows.map((r) => ({ kid: r.kid, masterKeyId: r.master_kid, createdAt: r.created_at, createdBy: r.created_by, retiredAt: r.retired_at, active: !r.retired_at, files: r.files, records: Number(r.records), needsRewrap: r.master_kid !== cipher.activeKid }));
  }
  // Wrapped keys only (useless without the master key): uploaded next to the archive so that it can be recovered with
  // the bucket and the master key alone.
  async function keyringDoc() {
    const rows = await db.all('SELECT kid, wrapped, master_kid, created_at, retired_at FROM storage_keys ORDER BY created_at');
    return JSON.stringify({ format: 'gt-obs-keyring-1', note: 'Storage data keys wrapped (AES-256-GCM) with the server master key. Not usable without it.', keys: rows }, null, 1);
  }

  // Whole-file envelope: "GTE1" | kid length (1 byte) | kid | iv (12) | ciphertext | tag (16). The object key is bound as
  // additional authenticated data, so a file moved to another name does not decrypt.
  function seal(buf, k, aad) {
    const iv = crypto.randomBytes(12); const c = crypto.createCipheriv('aes-256-gcm', k.key, iv); if (aad) c.setAAD(Buffer.from(aad));
    const ct = Buffer.concat([c.update(buf), c.final()]); const kid = Buffer.from(k.kid);
    return Buffer.concat([MAGIC, Buffer.from([kid.length]), kid, iv, ct, c.getAuthTag()]);
  }
  const isSealed = (buf) => buf.length > 34 && buf.subarray(0, 4).equals(MAGIC);
  async function open(buf, aad) {
    if (!isSealed(buf)) throw new Error('not an encrypted file');
    const n = buf[4]; const kid = buf.subarray(5, 5 + n).toString(); const iv = buf.subarray(5 + n, 17 + n);
    const key = await load(kid); const d = crypto.createDecipheriv('aes-256-gcm', key, iv); if (aad) d.setAAD(Buffer.from(aad));
    d.setAuthTag(buf.subarray(buf.length - 16));
    try { return Buffer.concat([d.update(buf.subarray(17 + n, buf.length - 16)), d.final()]); } catch (_) { throw new Error('encrypted file failed authentication (changed, truncated or moved)'); }
  }
  return { available, settings, putSettings, active, load, rotate, rewrap, list, keyringDoc, seal, open, isSealed, forget: () => cache.clear() };
}
module.exports = { createVault };
