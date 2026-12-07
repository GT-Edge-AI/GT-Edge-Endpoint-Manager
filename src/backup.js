'use strict';
// Scheduled, encrypted backups of the audit database to S3-compatible object storage, and restore.
//
// What is backed up: records (the audit trail, exactly as stored, with prev_hash / hash / hv), the chain head and anchors,
// API key hashes, devices and settings. Not backed up: admin sessions and the cookie secret.
// Format (.gtobk): chunked AES-256-GCM, so large backups stream without loading everything into memory.
//   header:  "GTOBK1\n" + kid + "\n" + 8-byte random file nonce
//   chunks:  4-byte length + ciphertext + 16-byte tag; IV = file nonce(8) + chunk counter(4); AAD = header + counter + last-flag
//   payload: gzip of NDJSON, first line = manifest, then {"t":table,"r":row} lines, last line = {"end":true,"sha256":{table:hash}}
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');
const { pipeline } = require('stream/promises');
const { Readable, Transform } = require('stream');
const { createS3 } = require('./s3');
const { parseCron, matches, nextRun } = require('./cron');
const { parseKeys } = require('./crypto');
const { canonical } = require('./integrity');

const MAGIC = 'GTOBK1\n';
const CHUNK = 1024 * 1024;
const LOCK_ID = 727002;

// ---------- encrypted container ----------
function keyring(cfg) {
  const text = cfg.backup.keys || cfg.encryptionKeys || (cfg.encryptionKeysFile && fs.existsSync(cfg.encryptionKeysFile) ? fs.readFileSync(cfg.encryptionKeysFile, 'utf8') : '');
  const keys = parseKeys(text); if (!keys.length) throw new Error('No backup encryption key: set OBS_BACKUP_KEYS (or OBS_BACKUP_KEYS_FILE)');
  return keys;
}
function encryptStream(key) {
  const nonce = crypto.randomBytes(8); const header = Buffer.concat([Buffer.from(MAGIC), Buffer.from(key.kid + '\n'), nonce]);
  let counter = 0; let pending = Buffer.alloc(0); let headerSent = false;
  const seal = (buf, last) => {
    const iv = Buffer.alloc(12); nonce.copy(iv); iv.writeUInt32BE(counter, 8);
    const c = crypto.createCipheriv('aes-256-gcm', key.key, iv); c.setAAD(Buffer.concat([header, Buffer.from([last ? 1 : 0]), iv.subarray(8)]));
    const ct = Buffer.concat([c.update(buf), c.final(), c.getAuthTag()]); const len = Buffer.alloc(4); len.writeUInt32BE(ct.length); counter++;
    return Buffer.concat([len, ct]);
  };
  return new Transform({
    transform(chunk, _e, cb) { if (!headerSent) { this.push(header); headerSent = true; } pending = Buffer.concat([pending, chunk]); while (pending.length > CHUNK) { this.push(seal(pending.subarray(0, CHUNK), false)); pending = pending.subarray(CHUNK); } cb(); },
    flush(cb) { if (!headerSent) this.push(header); this.push(seal(pending, true)); cb(); },
  });
}
// Decrypt a whole file buffer or stream of bytes into a Readable of plaintext chunks.
async function* decryptChunks(source, keys) {
  let buf = Buffer.alloc(0); let state = null; let counter = 0;
  for await (const piece of source) {
    buf = Buffer.concat([buf, piece]);
    for (;;) {
      if (!state) {
        if (buf.length < MAGIC.length) break;
        if (buf.subarray(0, MAGIC.length).toString() !== MAGIC) throw new Error('not a GT Edge backup file');
        const nl = buf.indexOf(10, MAGIC.length); if (nl < 0 || buf.length < nl + 9) break;
        const kid = buf.subarray(MAGIC.length, nl).toString(); const key = keys.find((k) => k.kid === kid);
        if (!key) throw new Error(`backup was encrypted with key "${kid}", which is not configured`);
        state = { header: buf.subarray(0, nl + 9), nonce: buf.subarray(nl + 1, nl + 9), key }; buf = buf.subarray(nl + 9); continue;
      }
      if (buf.length < 4) break; const len = buf.readUInt32BE(0); if (buf.length < 4 + len) break;
      const ct = buf.subarray(4, 4 + len); buf = buf.subarray(4 + len);
      const iv = Buffer.alloc(12); state.nonce.copy(iv); iv.writeUInt32BE(counter, 8);
      // the last chunk is the one with nothing after it; try as non-last first, then as last
      let plain = null;
      for (const last of [0, 1]) {
        try { const d = crypto.createDecipheriv('aes-256-gcm', state.key.key, iv); d.setAAD(Buffer.concat([state.header, Buffer.from([last]), iv.subarray(8)])); d.setAuthTag(ct.subarray(ct.length - 16)); plain = Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]); state.sawLast = last === 1; break; } catch (_) {}
      }
      if (!plain) throw new Error('backup is damaged or has been altered (authentication failed)');
      counter++; yield plain;
    }
  }
  if (!state || !state.sawLast || buf.length) throw new Error('backup is truncated or has trailing data');
}

// ---------- dump ----------
const TABLES = [
  { t: 'api_keys', sql: 'SELECT * FROM api_keys ORDER BY created_at, id' },
  { t: 'devices', sql: 'SELECT * FROM devices ORDER BY id' },
  { t: 'settings', sql: "SELECT * FROM settings WHERE key <> 'cookie_secret' AND key <> 'backup_state' ORDER BY key" },
  { t: 'chain_anchors', sql: 'SELECT * FROM chain_anchors ORDER BY id' },
  { t: 'chain_head', sql: 'SELECT * FROM chain_head ORDER BY id' },
  { t: 'schema_migrations', sql: 'SELECT * FROM schema_migrations ORDER BY version' },
  // 0.4.0: web-managed users, wrapped storage keys and the archive catalog, so a restored server can read its archive
  { t: 'users', sql: "SELECT * FROM users ORDER BY email", optional: true },
  { t: 'storage_keys', sql: 'SELECT * FROM storage_keys ORDER BY created_at', optional: true },
  { t: 'iceberg_tables', sql: 'SELECT * FROM iceberg_tables', optional: true },
  { t: 'iceberg_namespace_properties', sql: 'SELECT * FROM iceberg_namespace_properties', optional: true },
  { t: 'lake_state', sql: 'SELECT * FROM lake_state', optional: true },
  { t: 'lake_files', sql: 'SELECT * FROM lake_files ORDER BY min_seq', optional: true },
  // 0.6.4: the write-once deployment country lock travels with the backup
  { t: 'deployment_lock', sql: 'SELECT * FROM deployment_lock', optional: true },
];
async function* dumpLines(db, manifestExtra) {
  const c = await db.pool.connect(); const hashes = {}; const counts = {};
  const h = (t, line) => { (hashes[t] = hashes[t] || crypto.createHash('sha256')).update(line); counts[t] = (counts[t] || 0) + 1; };
  try {
    await c.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');   // one consistent snapshot while the server keeps ingesting
    const head = (await c.query('SELECT seq, hash FROM chain_head WHERE id = 1')).rows[0];
    yield JSON.stringify({ manifest: { product: require('./product').PRODUCT, format: 1, createdAt: new Date().toISOString(), chainHead: head, ...manifestExtra } }) + '\n';
    for (const { t, sql } of TABLES) for (const r of (await c.query(sql)).rows) { const line = JSON.stringify({ t, r }) + '\n'; h(t, line); yield line; }
    let after = 0;
    for (;;) {
      const rows = (await c.query('SELECT * FROM records WHERE seq > $1 AND seq <= $2 ORDER BY seq LIMIT 2000', [after, head.seq])).rows; if (!rows.length) break;
      for (const r of rows) { const line = JSON.stringify({ t: 'records', r }) + '\n'; h('records', line); yield line; }
      after = rows[rows.length - 1].seq;
    }
    await c.query('COMMIT');
    yield JSON.stringify({ end: true, counts, sha256: Object.fromEntries(Object.entries(hashes).map(([k, v]) => [k, v.digest('hex')])) }) + '\n';
  } catch (e) { try { await c.query('ROLLBACK'); } catch (_) {} throw e; } finally { c.release(); }
}

const stamp = (d = new Date()) => d.toISOString().replace(/[:.]/g, '-').replace('Z', 'Z');
const scrubWith = (cfg) => (m) => [cfg.backup.accessKeyId, cfg.backup.secretAccessKey].filter(Boolean).reduce((t, s) => t.split(s).join('[credential]'), String(m));

function s3For(cfg) {
  const b = cfg.backup;
  if (!b.bucket || !b.accessKeyId || !b.secretAccessKey) throw new Error('Object storage is not configured: set OBS_BACKUP_S3_BUCKET, OBS_BACKUP_S3_ACCESS_KEY_ID and OBS_BACKUP_S3_SECRET_ACCESS_KEY');
  return createS3({ endpoint: b.endpoint, region: b.region, bucket: b.bucket, prefix: b.prefix, accessKeyId: b.accessKeyId, secretAccessKey: b.secretAccessKey, pathStyle: b.pathStyle });
}

function createBackups({ cfg, db, store, log = () => {}, s3Factory = s3For, deployment = null }) {
  const scrub = scrubWith(cfg);
  const DEFAULTS = { enabled: cfg.backup.enabled, schedule: cfg.backup.schedule, retentionDays: cfg.backup.retentionDays, minKeep: cfg.backup.minKeep };
  let running = false; let timer = null; let lastTick = '';

  async function settings() {
    const r = await db.get("SELECT value FROM settings WHERE key = 'backup'"); return { ...DEFAULTS, ...(r ? r.value : {}) };
  }
  async function putSettings(patch, actor) {
    const cur = await settings(); const next = { ...cur };
    if (patch.enabled != null) next.enabled = !!patch.enabled;
    if (patch.schedule != null) { try { parseCron(patch.schedule); nextRun(patch.schedule); } catch (e) { const er = new Error('schedule: ' + e.message); er.status = 400; throw er; } next.schedule = String(patch.schedule).trim(); }
    if (patch.retentionDays != null) { const d = Number(patch.retentionDays); if (!Number.isInteger(d) || d < 1 || d > 3650) { const er = new Error('retentionDays must be a whole number from 1 to 3650'); er.status = 400; throw er; } next.retentionDays = d; }
    if (patch.minKeep != null) { const d = Number(patch.minKeep); if (!Number.isInteger(d) || d < 1 || d > 1000) { const er = new Error('minKeep must be a whole number from 1 to 1000'); er.status = 400; throw er; } next.minKeep = d; }
    if (next.enabled && !configured()) { const er = new Error('Object storage is not set up yet (Settings, Object storage), so backups cannot be switched on'); er.status = 400; throw er; }
    await db.run("INSERT INTO settings (key, value) VALUES ('backup', $1::jsonb) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value", [JSON.stringify(next)]);
    await store.audit('backup.settings', actor, { from: cur, to: next }, `Changed backup settings (${next.enabled ? 'on, ' + next.schedule + ' UTC, keep ' + next.retentionDays + ' days' : 'off'})`);
    return next;
  }
  const configured = () => !!(cfg.backup.bucket && cfg.backup.accessKeyId && cfg.backup.secretAccessKey);
  const sysActor = { subject: 'backup-job', method: 'system', role: 'admin' };

  // One backup run: dump -> gzip -> encrypt -> temp file -> upload -> rotate. Always writes an audit record (success or failure).
  async function run(actor = sysActor, trigger = 'manual') {
    if (running) { const e = new Error('a backup is already running'); e.status = 409; throw e; }
    running = true; const started = Date.now(); let tmp;
    const lock = await db.pool.connect(); let locked = false;
    try {
      locked = (await lock.query('SELECT pg_try_advisory_lock($1) AS ok', [LOCK_ID])).rows[0].ok;
      if (!locked) { const e = new Error('another server instance is running a backup'); e.status = 409; throw e; }
      const s3 = s3Factory(cfg); const keys = keyring(cfg); const key = keys[0];
      const ver = await store.verify().catch((e) => ({ ok: false, error: e.message }));
      tmp = path.join(cfg.backup.tmpDir || os.tmpdir(), `gtobk-${process.pid}-${Date.now()}.tmp`);
      const name = `gt-edge-audit-backup-${stamp()}.gtobk`;
      // 0.6.4: signed country / host watermark inside the encrypted payload (null until the server is locked)
      const watermark = deployment ? await deployment.watermark(name) : null;
      await pipeline(Readable.from(dumpLines(db, { trigger, watermark, chainVerified: !!ver.ok, chainVerifyError: ver.ok ? undefined : ver.error, chainVerifiedRecords: ver.checked, server: cfg.publicUrl })), zlib.createGzip(), encryptStream(key), fs.createWriteStream(tmp, { mode: 0o600 }));
      const size = fs.statSync(tmp).size;
      const sha = await new Promise((res, rej) => { const h = crypto.createHash('sha256'); fs.createReadStream(tmp).on('data', (d) => h.update(d)).on('end', () => res(h.digest('hex'))).on('error', rej); });
      const meta = { 'x-amz-meta-sha256': sha, 'x-amz-meta-product': 'gt-edge-audit' };
      const PART = cfg.backup.partSize || 16 * 1024 * 1024;
      if (size <= PART) await s3.put(name, fs.readFileSync(tmp), meta);
      else await s3.putMultipart(name, (async function* () { const fd = fs.openSync(tmp, 'r'); try { let pos = 0; for (;;) { const b = Buffer.alloc(PART); const n = fs.readSync(fd, b, 0, PART, pos); if (!n) break; pos += n; yield b.subarray(0, n); } } finally { fs.closeSync(fd); } })(), meta);
      const head = await db.get('SELECT seq, hash FROM chain_head WHERE id = 1');
      const detail = { object: s3.fullKey(name), bucket: cfg.backup.bucket, size, sha256: sha, encryptionKeyId: key.kid, trigger, durationMs: Date.now() - started, chainHeadAtBackup: undefined, chainVerified: !!ver.ok, watermark: watermark ? { country: watermark.country, mode: watermark.mode, serverId: watermark.serverId, hostId: watermark.hostId } : null };
      await store.audit('backup.run', actor, detail, `Backup completed: ${name} (${size} bytes)${ver.ok ? '' : ' - WARNING: audit chain verification failed at the time of backup'}`);
      await rotate(actor, s3);
      await db.run("INSERT INTO settings (key, value) VALUES ('backup_state', $1::jsonb) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value", [JSON.stringify({ lastRunAt: new Date().toISOString(), ok: true, object: name, size })]);
      log('info', `backup completed: ${name} (${size} bytes)`);
      return { ok: true, object: name, size, sha256: sha, chainVerified: !!ver.ok, headSeq: head.seq };
    } catch (e) {
      const msg = scrub(e.message);
      try { await store.audit('backup.failed', actor, { error: msg, trigger, durationMs: Date.now() - started }, `Backup FAILED: ${msg}`); } catch (_) {}
      try { await db.run("INSERT INTO settings (key, value) VALUES ('backup_state', $1::jsonb) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value", [JSON.stringify({ lastRunAt: new Date().toISOString(), ok: false, error: msg })]); } catch (_) {}
      log('error', 'backup failed: ' + msg);
      const err = new Error(msg); err.status = e.status || 500; err.backupFailed = true; err.expose = true; throw err;
    } finally {
      if (locked) { try { await lock.query('SELECT pg_advisory_unlock($1)', [LOCK_ID]); } catch (_) {} }
      lock.release(); running = false; if (tmp) try { fs.unlinkSync(tmp); } catch (_) {}
    }
  }

  // Rotation: delete backups older than retentionDays, but always keep the newest minKeep.
  async function rotate(actor, s3 = s3Factory(cfg), now = Date.now()) {
    const s = await settings();
    const items = (await s3.list('gt-edge-audit-backup-')).filter((o) => /\.gtobk$/.test(o.key)).sort((a, b) => (a.key < b.key ? 1 : -1));
    const cutoff = now - s.retentionDays * 864e5; const removed = [];
    items.forEach((o, i) => { if (i >= s.minKeep && new Date(o.lastModified).getTime() < cutoff) removed.push(o); });
    for (const o of removed) await s3.delete(o.key);
    if (removed.length) await store.audit('backup.rotate', actor || sysActor, { removed: removed.map((o) => o.key), retentionDays: s.retentionDays, minKeep: s.minKeep, remaining: items.length - removed.length }, `Backup rotation removed ${removed.length} object${removed.length === 1 ? '' : 's'} older than ${s.retentionDays} days`);
    return { removed: removed.map((o) => o.key), remaining: items.length - removed.length };
  }

  async function list() {
    const s3 = s3Factory(cfg);
    return (await s3.list('gt-edge-audit-backup-')).filter((o) => /\.gtobk$/.test(o.key)).sort((a, b) => (a.key < b.key ? 1 : -1));
  }
  // Connection test: write, read back and delete a tiny probe object.
  async function test(actor) {
    try {
      const s3 = s3Factory(cfg); const k = `probe-${crypto.randomBytes(6).toString('hex')}.txt`; const body = Buffer.from('gt-edge backup connection test ' + new Date().toISOString());
      await s3.put(k, body); const back = await s3.get(k); await s3.delete(k);
      if (!back.equals(body)) throw new Error('object storage returned different data than was written');
      await store.audit('backup.test', actor, { provider: cfg.backup.provider, bucket: cfg.backup.bucket, endpoint: cfg.backup.endpoint || 'aws' }, 'Object storage connection test passed');
      return { ok: true };
    } catch (e) { const msg = scrub(e.message); await store.audit('backup.test', actor, { ok: false, error: msg }, `Object storage connection test FAILED: ${msg}`).catch(() => {}); const er = new Error(msg); er.status = 502; er.expose = true; throw er; }
  }
  async function status() {
    const s = await settings(); const st = await db.get("SELECT value FROM settings WHERE key = 'backup_state'");
    let next = null; try { if (s.enabled) next = nextRun(s.schedule).toISOString(); } catch (_) {}
    return { configured: configured(), destination: configured() ? { provider: cfg.backup.provider, endpoint: cfg.backup.endpoint || 'AWS S3', region: cfg.backup.region, bucket: cfg.backup.bucket, prefix: cfg.backup.prefix || '' } : null, settings: s, nextRunAt: next, last: st ? st.value : null, running, encryption: 'AES-256-GCM, key ' + (() => { try { return keyring(cfg)[0].kid; } catch (_) { return 'NOT SET'; } })() };
  }

  // Scheduler: checks every 20 s whether the current UTC minute matches the schedule; the advisory lock keeps multiple instances from both running.
  function start() {
    timer = setInterval(async () => {
      try {
        const now = new Date(); const minute = now.toISOString().slice(0, 16); if (minute === lastTick) return;
        const s = await settings(); if (!s.enabled || !configured()) return;
        if (!matches(parseCron(s.schedule), now)) return;
        lastTick = minute; await run(sysActor, 'schedule');
      } catch (e) { if (!e.backupFailed && e.status !== 409) log('error', 'backup scheduler: ' + scrub(e.message)); }
    }, 20000);
    timer.unref();
  }
  const stop = () => clearInterval(timer);
  return { run, rotate, list, test, status, settings, putSettings, start, stop, scheduleTick: undefined };
}

// ---------- restore (command line) ----------
// Reads a .gtobk file (path or Buffer), checks authentication, per-table hashes and the hash chain, and loads it into an EMPTY database.
// 0.6.4: a watermarked backup restores only into a server locked to the same country (deployment.restoreCheck); every
// attempt, refused or not, is audited.
async function restore(o) {
  const actor = o.actor || { subject: 'cli-restore', method: 'cli', role: 'admin' };
  let deployment = o.deployment;
  if (!deployment) { const { createDeployment } = require('./deployment'); const { createDesktopConfigs } = require('./desktopconfig'); deployment = createDeployment({ cfg: o.cfg, db: o.db, store: o.store, signer: createDesktopConfigs({ cfg: o.cfg, db: o.db, store: o.store, cipher: o.store.cipher }).signingKey }); }
  let r;
  try { r = await restoreInner({ ...o, actor, deployment }); } catch (e) {
    // the attempt is audited; while the database is still empty it is parked so that a corrected restore can follow
    await deployment.auditOrPark('backup.restore_refused', actor, { error: String(e.message).slice(0, 400), watermark: e.watermark || null }, `Restore refused: ${String(e.message).slice(0, 200)}`, true).catch(() => {});
    throw e;
  }
  await deployment.flushPending().catch(() => {});
  return r;
}
async function restoreInner({ db, store, cfg, source, actor, deployment, lockAs = null }) {
  const existing = await db.get('SELECT count(*)::int AS n FROM records');
  if (existing.n) throw new Error('The target database already contains audit records. Restore only into a new, empty database.');
  let policy = null;
  const keys = keyring(cfg);
  const src = Buffer.isBuffer(source) ? Readable.from([source]) : fs.createReadStream(source);
  const gunzip = zlib.createGunzip();
  require('stream').pipeline(Readable.from(decryptChunks(src, keys)), gunzip, () => {});   // pipeline forwards a decryption error to the reader below
  const plain = gunzip;
  let tail = ''; let manifest = null; let end = null; const counts = {}; const hashes = {}; const batch = { records: [] };
  const c = await db.pool.connect();
  const cols = {};
  const colsOf = async (t) => cols[t] || (cols[t] = (await c.query('SELECT column_name FROM information_schema.columns WHERE table_name = $1', [t])).rows.map((r) => r.column_name));
  const insert = async (t, rows) => {
    if (!rows.length) return; const known = await colsOf(t);
    for (const r of rows) {
      const k = Object.keys(r).filter((x) => known.includes(x)); const vals = k.map((x) => (t === 'settings' && x === 'value') || (r[x] !== null && typeof r[x] === 'object') ? JSON.stringify(r[x]) : r[x]);
      if (t === 'api_keys') { const i = k.indexOf('rotated_from'); if (i >= 0) vals[i] = null; }   // set after all keys exist
      if (t === 'deployment_lock') continue;   // 0.6.4: the target keeps its own lock (same country, checked below) and its own host binding
      await c.query(`INSERT INTO ${t} (${k.map((x) => '"' + x + '"').join(',')}) VALUES (${k.map((_, i) => '$' + (i + 1)).join(',')}) ${t === 'chain_head' ? 'ON CONFLICT (id) DO UPDATE SET seq = EXCLUDED.seq, hash = EXCLUDED.hash' : t === 'schema_migrations' || t === 'settings' || t === 'users' || t === 'storage_keys' || t === 'iceberg_tables' || t === 'iceberg_namespace_properties' ? 'ON CONFLICT DO NOTHING' : t === 'lake_state' ? 'ON CONFLICT (id) DO UPDATE SET ' + k.filter((x) => x !== 'id').map((x) => `"${x}" = EXCLUDED."${x}"`).join(', ') : ''}`, vals);
    }
  };
  try {
    await c.query('BEGIN');
    const flush = async () => { await insert('records', batch.records); batch.records = []; };
    const handle = async (line) => {
      if (!line) return; const o = JSON.parse(line);
      if (o.manifest) {
        manifest = o.manifest; policy = await deployment.restoreCheck(manifest, lockAs, actor);
        if (!policy.ok) { const e = new Error('Restore refused: ' + policy.reason); const w = manifest.watermark; e.watermark = w ? { country: w.country, serverId: w.serverId, hostId: w.hostId } : null; throw e; }
        return;
      }
      if (!manifest) throw new Error('backup is incomplete (no manifest)');
      if (o.end) { end = o; return; }
      const withNl = line + '\n'; (hashes[o.t] = hashes[o.t] || crypto.createHash('sha256')).update(withNl); counts[o.t] = (counts[o.t] || 0) + 1;
      if (o.t === 'records') { batch.records.push(o.r); if (batch.records.length >= 500) await flush(); }
      else await insert(o.t, [o.r]);
      if (o.t === 'api_keys' && o.r.rotated_from) (batch.rot = batch.rot || []).push([o.r.id, o.r.rotated_from]);
    };
    for await (const chunk of plain) { tail += chunk.toString('utf8'); let i; while ((i = tail.indexOf('\n')) >= 0) { await handle(tail.slice(0, i)); tail = tail.slice(i + 1); } }
    await handle(tail); await flush();
    for (const [id, from] of batch.rot || []) await c.query('UPDATE api_keys SET rotated_from = $1 WHERE id = $2', [from, id]);
    if (!manifest || !end) throw new Error('backup is incomplete');
    for (const [t, h] of Object.entries(end.sha256)) if (!hashes[t] || hashes[t].digest('hex') !== h) throw new Error(`table "${t}" does not match its recorded checksum`);
    await c.query('COMMIT');
  } catch (e) { try { await c.query('ROLLBACK'); } catch (_) {} throw e; } finally { c.release(); }
  const ver = await store.verify();
  await store.audit('backup.restore', actor, { fromBackupCreatedAt: manifest.createdAt, records: counts.records || 0, chainVerified: ver.ok, chainHeadInBackup: manifest.chainHead, watermark: manifest.watermark ? { country: manifest.watermark.country, serverId: manifest.watermark.serverId, hostId: manifest.watermark.hostId, sameHost: !!(policy && policy.sameHost) } : null }, `Restored ${counts.records || 0} records from a backup created ${manifest.createdAt}${ver.ok ? '' : ' - WARNING: chain verification FAILED'}`);
  return { manifest, counts, verify: ver, policy };
}

module.exports = { createBackups, restore, encryptStream, decryptChunks, keyring, TABLES };
