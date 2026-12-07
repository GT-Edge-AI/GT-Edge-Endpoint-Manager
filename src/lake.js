'use strict';
// Near-real-time streaming of the audit trail to object storage as an Apache Iceberg table, and the archive read path.
//
// Every few seconds the server takes the records above the lake watermark, checks each record's hash, writes one Parquet
// file per partition (tenant / day / record type) with the embedded DuckDB, uploads it, writes the Iceberg manifest,
// manifest list and table metadata, and then, in ONE PostgreSQL transaction, moves the catalog pointer and the watermark.
// A crash before that transaction leaves only unreferenced files; nothing is committed twice and nothing is skipped.
// Local retention never removes records above the watermark (see store.purge).
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createS3 } = require('./s3');
const { openDuck, runTimed } = require('./duck');
const ice = require('./iceberg');
const { recordHash, GENESIS } = require('./integrity');

const LOCK_ID = 727003;
const CATALOG = 'gt_edge';
const iso = (t) => (t == null ? null : new Date(t).toISOString());
const safePart = (v) => String(v).replace(/[^A-Za-z0-9._-]/g, '_');

function createLake({ cfg, db, store, vault = null, log = () => {} }) {
  const L = cfg.lake; const b = cfg.backup;   // live objects: the web console can change storage settings at run time
  const encrypt = () => L.encrypt !== false;
  const configured = () => !!(L.enabled && b.bucket && b.accessKeyId && b.secretAccessKey);
  let P = null;   // paths for the current storage settings
  const paths = () => {
    if (P && P.bucket === b.bucket && P.pfx === b.prefix) return P;
    const keyPrefix = [b.prefix, L.prefix].filter(Boolean).join('/').replace(/\/+$/, '');
    const tableKey = `${keyPrefix}/${L.namespace}/${L.table}`;
    return (P = { bucket: b.bucket, pfx: b.prefix, keyPrefix, tableKey, location: `s3://${b.bucket}/${tableKey}` });
  };
  const metaUri = (v) => `${paths().location}/metadata/v${v}.metadata.json`;
  const keyOf = (uri) => uri.replace(/^s3:\/\/[^/]+\//, '');
  let s3 = null; const S3 = () => s3 || (s3 = createS3({ endpoint: b.endpoint, region: b.region, bucket: b.bucket, prefix: '', accessKeyId: b.accessKeyId, secretAccessKey: b.secretAccessKey, pathStyle: b.pathStyle }));
  let writer = null; let reader = null; let timer = null; let running = false; let lastAudit = {}; let stopped = false; let keyringFor = null;
  const scrub = (m) => [b.accessKeyId, b.secretAccessKey].filter(Boolean).reduce((t, x) => t.split(x).join('[credential]'), String(m)).replace(/add_parquet_key\([^)]*\)/gi, 'add_parquet_key([key])');
  const hooks = {};   // test hooks (crash simulation)

  async function state() { return db.get('SELECT * FROM lake_state WHERE id = 1'); }

  // Rate-limited audit entries for failures and backlog (at most one per kind per auditEveryMinutes while the condition lasts).
  async function auditOnce(kind, detail, message) {
    const now = Date.now(); if (lastAudit[kind] && now - lastAudit[kind] < L.auditEveryMinutes * 60000) return;
    lastAudit[kind] = now; await store.audit(kind, { subject: 'lake-stream', method: 'system', role: 'admin' }, detail, message).catch(() => {});
  }

  // Plain row for the lake (exactly the hashed values) plus the convenience columns.
  function toLakeRow(r) {
    const message = store.dec(r.message); const data = store.dec(r.data);
    const row = { seq: Number(r.seq), id: r.id, device_id: r.device_id, type: r.type, ts: iso(r.ts), received_at: iso(r.received_at), level: r.level, kind: r.kind, name: r.name,
      message, value: r.value == null ? null : Number(r.value), data, actor: r.actor, model: r.model, provider: r.provider, conversation_id: r.conversation_id, hv: r.hv, prev_hash: r.prev_hash, hash: r.hash };
    if (recordHash(r.prev_hash, row) !== r.hash) throw Object.assign(new Error(`record #${row.seq} does not match its hash; streaming stopped so a changed record is not archived`), { integrity: true });
    let d = {}; try { d = JSON.parse(data); } catch (_) {}
    const out = { ...row, tenant: L.tenant, prompt: null, response: null, api_method: null, api_host: null, api_path: null, api_status: null, duration_ms: null, total_tokens: null, unit: null };
    if (r.type === 'conversation') { out.prompt = Array.isArray(d.messages) ? d.messages.map((m) => `${m.role}: ${m.content}`).join('\n') : null; out.response = d.response == null ? null : String(d.response); out.total_tokens = d.totalTokens ?? null; out.duration_ms = d.totalMs ?? null; }
    if (r.type === 'event' && (r.kind === 'api_call' || r.kind === 'network')) { out.api_method = d.method || null; out.api_host = d.host || null; out.api_path = d.path || d.url || d.endpoint || null; out.api_status = Number.isFinite(Number(d.status)) ? Number(d.status) : null; out.duration_ms = d.durationMs ?? d.ms ?? null; }
    if (r.type === 'event' && r.kind === 'usage') { out.total_tokens = d.totalTokens ?? null; out.duration_ms = d.totalMs ?? null; }
    if (r.type === 'metric') out.unit = d.unit || null;
    if (out.duration_ms != null && !Number.isFinite(Number(out.duration_ms))) out.duration_ms = null;
    if (out.total_tokens != null && !Number.isFinite(Number(out.total_tokens))) out.total_tokens = null;
    return out;
  }

  // DuckDB knows a storage key only by name; the key itself is registered in memory and never appears in a log.
  async function registerKey(d, kid) {
    if (!kid || d.keys.has(kid)) return;
    if (!/^[A-Za-z0-9]{1,40}$/.test(kid)) throw new Error('invalid storage key id');
    const key = await vault.load(kid);
    try { await d.con.run(`PRAGMA add_parquet_key('${kid}', '${key.toString('base64')}')`); } catch (_) { throw new Error(`storage key ${kid} could not be loaded into the archive engine`); }
    d.keys.add(kid);
  }
  async function writerDuck() { if (!writer) { writer = await openDuck(cfg, { s3: false }); writer.keys = new Set(); } return writer; }
  async function parquetFor(rows, tmpDir, kid) {
    const w = await writerDuck(); const base = path.join(tmpDir, crypto.randomUUID());
    fs.writeFileSync(base + '.ndjson', rows.map((r) => JSON.stringify(r)).join('\n') + '\n', { mode: 0o600 });
    const cols = ice.COLUMNS.map(([, n, t]) => `'${n}': '${ice.DUCK_TYPES[t]}'`).join(', ');
    const ids = ice.COLUMNS.map(([id, n]) => `${n}: ${id}`).join(', ');
    const sel = ice.COLUMNS.map(([, n]) => `"${n}"`).join(', ');
    if (kid) await registerKey(w, kid);
    try {
      await w.con.run(`COPY (SELECT ${sel} FROM read_json('${base}.ndjson', format = 'newline_delimited', columns = {${cols}}) ORDER BY seq) TO '${base}.parquet' (FORMAT parquet, COMPRESSION zstd, FIELD_IDS {${ids}}${kid ? `, ENCRYPTION_CONFIG {footer_key: '${kid}'}` : ''})`);
    } finally { fs.rmSync(base + '.ndjson', { force: true }); }
    return base + '.parquet';
  }
  // Metadata objects (manifests, manifest lists, table metadata) are sealed with the same storage key.
  const metaBody = (buf, k, key) => (k ? vault.seal(buf, k, key) : buf);

  // One commit. Returns { committed, records } (0 when there is nothing new).
  async function flushOnce() {
    if (!configured()) return { committed: 0, records: 0 };
    const lock = await db.pool.connect(); let locked = false; const tmpDir = fs.mkdtempSync(path.join(L.tmpDir || os.tmpdir(), 'gtlake-'));
    try {
      locked = (await lock.query('SELECT pg_try_advisory_lock($1) AS ok', [LOCK_ID])).rows[0].ok; if (!locked) return { committed: 0, records: 0, busy: true };
      const st = await state();
      const rows = await db.all('SELECT * FROM records WHERE seq > $1 ORDER BY seq LIMIT $2', [st.watermark, L.batchMax]);
      if (!rows.length) return { committed: 0, records: 0 };
      // fail closed: with encryption on, nothing leaves the server unencrypted
      let k = null;
      if (encrypt()) {
        if (!vault || !vault.available()) throw new Error('archive encryption is on but the server master key is not configured (OBS_ENCRYPTION_KEYS); nothing was uploaded');
        k = await vault.active();
      }
      const { tableKey, location, keyPrefix, bucket } = paths();
      if (k) { const doc = await vault.keyringDoc(); const h = crypto.createHash('sha256').update(doc).digest('hex'); if (keyringFor !== h) { await S3().put(`${keyPrefix}/_keys/keyring.json`, Buffer.from(doc), { 'content-type': 'application/json' }); keyringFor = h; } }   // re-uploaded after a rotation or re-wrap
      const lakeRows = rows.map(toLakeRow);
      const meta = st.metadata || ice.initialMetadata(location, { 'gt.tenant': L.tenant });
      if (k) meta.properties = { ...(meta.properties || {}), 'gt.encryption': 'server-side: Parquet modular encryption (AES-GCM) for data files, AES-256-GCM for metadata files; keys managed by the server' };
      const snapshotId = ice.newSnapshotId(); const seqNo = meta['last-sequence-number'] + 1;
      const groups = new Map();
      for (const r of lakeRows) { const day = r.ts.slice(0, 10); const g = `${r.tenant}|${day}|${r.type}`; if (!groups.has(g)) groups.set(g, { tenant: r.tenant, day, type: r.type, rows: [] }); groups.get(g).rows.push(r); }
      const files = [];
      for (const g of groups.values()) {
        const local = await parquetFor(g.rows, tmpDir, k && k.kid); const size = fs.statSync(local).size;
        const key = `${tableKey}/data/tenant=${safePart(g.tenant)}/ts_day=${g.day}/type=${safePart(g.type)}/${String(g.rows[0].seq).padStart(12, '0')}-${crypto.randomUUID()}${k ? '-' + k.kid : ''}.parquet`;
        await S3().put(key, fs.readFileSync(local)); fs.unlinkSync(local);
        files.push({ path: `s3://${bucket}/${key}`, tenant: g.tenant, day: g.day, type: g.type, recordCount: g.rows.length, size, minSeq: g.rows[0].seq, maxSeq: g.rows[g.rows.length - 1].seq });
      }
      if (hooks.afterDataUpload) await hooks.afterDataUpload();
      let manifests = st.manifests || []; const entries = files.map((f) => ({ status: 1, snapshotId, sequenceNumber: seqNo, file: f }));
      let existing = [];
      if (manifests.length + 1 > L.maxManifests) {
        existing = (await db.all('SELECT * FROM lake_files ORDER BY min_seq')).map((x) => ({ status: 0, snapshotId: Number(x.snapshot_id), sequenceNumber: Number(x.data_sequence), file: { path: x.path, tenant: x.tenant, day: iso(x.record_date).slice(0, 10), type: x.type, recordCount: Number(x.record_count), size: Number(x.size_bytes) } }));
        manifests = [];
      }
      const mKey = `${tableKey}/metadata/${crypto.randomUUID()}-m0.avro`; const mBytes = metaBody(ice.manifestBytes([...existing, ...entries]), k, mKey);
      await S3().put(mKey, mBytes);
      const added = { manifest_path: `s3://${bucket}/${mKey}`, manifest_length: mBytes.length, partition_spec_id: 0, content: 0, sequence_number: seqNo,
        min_sequence_number: existing.length ? Math.min(seqNo, ...existing.map((e) => e.sequenceNumber)) : seqNo, added_snapshot_id: snapshotId,
        added_files_count: entries.length, existing_files_count: existing.length, deleted_files_count: 0, added_rows_count: lakeRows.length,
        existing_rows_count: existing.reduce((n, e) => n + e.file.recordCount, 0), deleted_rows_count: 0 };
      manifests = [...manifests, added];
      const totals = await db.get('SELECT count(*)::bigint AS files, coalesce(sum(record_count),0)::bigint AS records FROM lake_files');
      const summary = { operation: 'append', 'added-data-files': String(files.length), 'added-records': String(lakeRows.length), 'total-data-files': String(Number(totals.files) + files.length), 'total-records': String(Number(totals.records) + lakeRows.length), 'gt.min-seq': String(lakeRows[0].seq), 'gt.max-seq': String(lakeRows[lakeRows.length - 1].seq) };
      const mlKey = `${tableKey}/metadata/snap-${snapshotId}-1-${crypto.randomUUID()}.avro`;
      const next = ice.addSnapshot(meta, { snapshotId, manifestList: `s3://${bucket}/${mlKey}`, summary, previousMetadataFile: st.metadata ? metaUri(st.version) : null });
      await S3().put(mlKey, metaBody(ice.manifestListBytes(manifests, snapshotId, next.parentId, next.sequenceNumber), k, mlKey));
      const version = st.version + 1; const metaKey = keyOf(metaUri(version));
      await S3().put(metaKey, metaBody(Buffer.from(JSON.stringify(next.meta)), k, metaKey), { 'content-type': k ? 'application/octet-stream' : 'application/json' });
      await S3().put(`${tableKey}/metadata/version-hint.text`, Buffer.from(String(version)));
      if (hooks.beforeCommit) await hooks.beforeCommit();
      // commit: catalog pointer + watermark + file list, atomically
      await db.tx(async (t) => {
        const cur = await t.get('SELECT * FROM lake_state WHERE id = 1 FOR UPDATE');
        if (Number(cur.version) !== Number(st.version)) throw new Error('lake state changed during commit; will retry');
        const upd = await t.run(`UPDATE iceberg_tables SET metadata_location = $1, previous_metadata_location = metadata_location WHERE catalog_name = $2 AND table_namespace = $3 AND table_name = $4 AND metadata_location IS NOT DISTINCT FROM $5`, [metaUri(version), CATALOG, L.namespace, L.table, st.version ? metaUri(st.version) : null]);
        if (!upd.changes) {
          if (st.version) throw new Error('catalog pointer moved by someone else; refusing to overwrite');
          await t.run('INSERT INTO iceberg_tables (catalog_name, table_namespace, table_name, metadata_location, previous_metadata_location, iceberg_type) VALUES ($1,$2,$3,$4,NULL,$5)', [CATALOG, L.namespace, L.table, metaUri(version), 'TABLE']);
          await t.run("INSERT INTO iceberg_namespace_properties (catalog_name, namespace, property_key, property_value) VALUES ($1,$2,'exists','true') ON CONFLICT DO NOTHING", [CATALOG, L.namespace]);
        }
        for (const f of files) await t.run('INSERT INTO lake_files (path, tenant, record_date, type, record_count, size_bytes, min_seq, max_seq, snapshot_id, data_sequence, key_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)', [f.path, f.tenant, f.day, f.type, f.recordCount, f.size, f.minSeq, f.maxSeq, snapshotId, seqNo, k ? k.kid : null]);
        await t.run('UPDATE lake_state SET table_location = $1, watermark = $2, metadata = $3::jsonb, manifests = $4::jsonb, version = $5, last_commit_at = now(), last_error = NULL, failing_since = NULL WHERE id = 1',
          [location, lakeRows[lakeRows.length - 1].seq, JSON.stringify(next.meta), JSON.stringify(manifests), version]);
      });
      if (st.failing_since) await store.audit('lake.recovered', { subject: 'lake-stream', method: 'system', role: 'admin' }, { since: st.failing_since, lastError: st.last_error }, 'Streaming to object storage recovered').catch(() => {});
      return { committed: 1, records: lakeRows.length, files: files.length, encrypted: !!k, keyId: k ? k.kid : null, watermark: lakeRows[lakeRows.length - 1].seq, more: rows.length === L.batchMax };
    } catch (e) {
      const msg = scrub(e.message);
      await db.run('UPDATE lake_state SET last_error = $1, last_error_at = now(), failing_since = coalesce(failing_since, now()) WHERE id = 1', [msg]).catch(() => {});
      await auditOnce('lake.failed', { error: msg, integrity: !!e.integrity }, `Streaming to object storage FAILED: ${msg}`);
      log('error', 'lake streaming: ' + msg);
      throw Object.assign(new Error(msg), { status: e.status || 500, expose: true });
    } finally {
      if (locked) { try { await lock.query('SELECT pg_advisory_unlock($1)', [LOCK_ID]); } catch (_) {} }
      lock.release(); try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {}
    }
  }

  async function backlogCheck() {
    const st = await state(); const head = await db.get('SELECT seq FROM chain_head WHERE id = 1');
    const backlog = Number(head.seq) - Number(st.watermark);
    const oldest = backlog > 0 ? await db.get('SELECT received_at FROM records WHERE seq > $1 ORDER BY seq LIMIT 1', [st.watermark]) : null;
    const lagSec = oldest ? Math.round((Date.now() - new Date(oldest.received_at)) / 1000) : 0;
    if (backlog >= L.backlogAlertRecords || lagSec >= L.backlogAlertSeconds) await auditOnce('lake.backlog', { backlog, lagSeconds: lagSec, watermark: Number(st.watermark) }, `Streaming backlog: ${backlog} records not yet in object storage (oldest waiting ${lagSec} s)`);
    return { backlog, lagSec };
  }

  function start() {
    stopped = false; clearTimeout(timer);
    const tick = async () => {
      if (stopped) return; let again = false;
      if (configured() && !running) { running = true; try { const r = await flushOnce(); again = !!r.more; } catch (_) { /* audited */ } try { await backlogCheck(); } catch (_) {} running = false; }
      if (!stopped) { timer = setTimeout(tick, again ? 50 : L.flushSeconds * 1000); if (timer.unref) timer.unref(); }
    };
    timer = setTimeout(tick, 1000); if (timer.unref) timer.unref();
  }
  function closeEngines() { for (const d of [writer, reader]) if (d) d.close(); writer = null; reader = null; }
  function stop() { stopped = true; clearTimeout(timer); closeEngines(); }
  // Storage settings changed in the web console: drop clients so the next use picks up the new settings.
  function reset() { s3 = null; P = null; keyringFor = null; closeEngines(); }

  async function status() {
    const st = await state(); const head = await db.get('SELECT seq FROM chain_head WHERE id = 1'); const files = await db.get('SELECT count(*)::int AS n, coalesce(sum(record_count),0)::bigint AS r, coalesce(sum(size_bytes),0)::bigint AS s, count(*) FILTER (WHERE key_id IS NULL)::int AS plain FROM lake_files');
    const local = await db.get('SELECT min(seq) AS min, count(*)::bigint AS n FROM records');
    return { enabled: !!L.enabled, configured: configured(), encryption: encrypt() ? (vault && vault.available() ? 'on' : 'missing master key') : 'off', unencryptedFiles: files.plain,
      tableLocation: b.bucket ? paths().location : null, catalog: { type: 'SQL (Iceberg JDBC layout) in the server database', name: CATALOG, namespace: L.namespace, table: L.table },
      metadataLocation: st.version ? metaUri(st.version) : null, watermark: Number(st.watermark), chainHead: Number(head.seq), backlog: Number(head.seq) - Number(st.watermark),
      lastCommitAt: st.last_commit_at, lastError: st.last_error, lastErrorAt: st.last_error_at, failingSince: st.failing_since, flushSeconds: L.flushSeconds,
      files: files.n, archivedRecords: Number(files.r), bytes: Number(files.s), localMinSeq: local.min == null ? null : Number(local.min), localRecords: Number(local.n) };
  }

  // ---------- archive read path (internal; users never see SQL) ----------
  // Files are selected from lake_files (the server's own catalog) and read with read_parquet, so pruning by sequence,
  // record type and day happens before anything is fetched, and each file is decrypted with its own storage key.
  async function readerDuck() { if (!reader) { reader = await openDuck(cfg, { s3: true }); reader.keys = new Set(); } return reader; }
  const lit = (v) => (v == null ? 'NULL' : typeof v === 'number' ? (Number.isFinite(v) ? String(v) : 'NULL') : `'${String(v).replace(/'/g, "''")}'`);
  async function sourceFor(r, files) {
    const groups = new Map(); for (const f of files) { const g = f.key_id || ''; if (!groups.has(g)) groups.set(g, []); groups.get(g).push(f.path); }
    const parts = [];
    for (const [kid, list] of groups) { if (kid) await registerKey(r, kid); parts.push(`SELECT * FROM read_parquet([${list.map(lit).join(',')}]${kid ? `, encryption_config = {footer_key: '${kid}'}` : ''})`); }
    return parts.join(' UNION ALL ');
  }
  async function run(sql, files) {
    if (!files.length) return [];
    const r = await readerDuck();
    const res = await runTimed(r.con, `WITH lake AS (${await sourceFor(r, files)}) ${sql}`, L.queryTimeoutMs);
    return res.getRowObjectsJS();
  }
  async function filesFor({ below, types, since, until, order = 'DESC' } = {}) {
    const w = ['min_seq < $1']; const p = [Number(below)];
    if (types && types.length) { p.push(types); w.push(`type = ANY($${p.length})`); }
    if (since) { p.push(new Date(since).toISOString().slice(0, 10)); w.push(`record_date >= $${p.length}::date - 1`); }
    if (until) { p.push(new Date(until).toISOString().slice(0, 10)); w.push(`record_date <= $${p.length}::date + 1`); }
    return db.all(`SELECT path, key_id, snapshot_id, min_seq, max_seq FROM lake_files WHERE ${w.join(' AND ')} ORDER BY max_seq ${order === 'ASC' ? 'ASC' : 'DESC'}`, p);
  }
  // Commits are disjoint, ordered ranges of the chain; reading whole commits in order keeps results in seq order.
  function byCommit(files, order) {
    const m = new Map(); for (const f of files) { const k = String(f.snapshot_id); if (!m.has(k)) m.set(k, { files: [], max: 0, min: Infinity }); const c = m.get(k); c.files.push(f); c.max = Math.max(c.max, Number(f.max_seq)); c.min = Math.min(c.min, Number(f.min_seq)); }
    return [...m.values()].sort((a, b2) => (order === 'ASC' ? a.min - b2.min : b2.max - a.max));
  }
  // Rows in seq order (newest first by default) matching a server-built WHERE clause, reading as few files as needed.
  async function scan({ where, order = 'DESC', limit, below, types, since, until, cols = '*', batchFiles = 64 }) {
    const commits = byCommit(await filesFor({ below, types, since, until, order }), order);
    const out = []; let i = 0;
    while (i < commits.length && out.length < limit) {
      const batch = []; while (i < commits.length && batch.length < batchFiles) batch.push(...commits[i++].files);
      out.push(...await run(`SELECT ${cols} FROM lake ${where} ORDER BY seq ${order === 'ASC' ? 'ASC' : 'DESC'} LIMIT ${Number(limit - out.length)}`, batch));
    }
    return out;
  }
  // Aggregates over all matching archived files.
  async function aggregate(sql, { below, types } = {}) { return run(sql, await filesFor({ below, types })); }
  async function archivedCounts(below) {
    const full = await db.get(`SELECT coalesce(sum(record_count),0)::bigint AS records, coalesce(sum(record_count) FILTER (WHERE type = 'conversation'),0)::bigint AS conversations, min(record_date) AS oldest_day FROM lake_files WHERE max_seq < $1`, [below]);
    let records = Number(full.records); let conversations = Number(full.conversations);
    const straddle = await db.all('SELECT path, key_id, snapshot_id, min_seq, max_seq FROM lake_files WHERE min_seq < $1 AND max_seq >= $1', [below]);
    if (straddle.length) { const x = (await run(`SELECT count(*) AS n, count(*) FILTER (WHERE type = 'conversation') AS c FROM lake WHERE seq < ${Number(below)}`, straddle))[0]; records += Number(x.n); conversations += Number(x.c); }
    let oldest = null;
    const first = await db.all('SELECT path, key_id, snapshot_id, min_seq, max_seq FROM lake_files WHERE snapshot_id = (SELECT snapshot_id FROM lake_files ORDER BY min_seq LIMIT 1)');
    if (first.length && records) oldest = (await run('SELECT min(ts) AS t FROM lake', first))[0].t;
    return { records, conversations, oldest };
  }

  // Archived records only: those no longer in local storage (seq below the oldest local record).
  async function archiveBoundary() { const r = await db.get('SELECT min(seq) AS min FROM records'); const st = await state(); return { below: r.min == null ? Number(st.watermark) + 1 : Number(r.min), watermark: Number(st.watermark) }; }

  // Verify the hash chain over the archived data (decrypting each file), and that it joins the local chain.
  async function verify() {
    const all = await db.all('SELECT path, key_id, snapshot_id, min_seq, max_seq FROM lake_files');
    if (!all.length) return { ok: true, checked: 0, note: 'nothing archived yet' };
    const commits = byCommit(all, 'ASC');
    let prev = null; let expect = null; let checked = 0; let first = null; let i = 0;
    while (i < commits.length) {
      const batch = []; while (i < commits.length && batch.length < 64) batch.push(...commits[i++].files);
      let rows;
      try { rows = await run('SELECT * FROM lake ORDER BY seq', batch); } catch (e) {
        // find the file that cannot be read or decrypted
        for (const f of batch) { try { await run('SELECT * FROM lake', [f]); } catch (e2) { return { ok: false, checked, seq: Number(f.min_seq), file: f.path, error: `archive file cannot be read or failed decryption/authentication (changed, replaced or missing): ${scrub(e2.message).split('\n')[0]}` }; } }
        return { ok: false, checked, error: 'archive could not be read: ' + scrub(e.message).split('\n')[0] };
      }
      for (const x of rows) {
        const row = { ...x, seq: Number(x.seq), hv: x.hv == null ? 1 : Number(x.hv), value: x.value == null ? null : Number(x.value) };
        if (first == null) {
          first = row.seq; prev = row.prev_hash; expect = row.seq;
          if (first === 1 && row.prev_hash !== GENESIS) return { ok: false, checked, seq: 1, error: 'first archived record does not start the chain' };
          if (first > 1) { const anc = await db.get('SELECT hash FROM chain_anchors WHERE seq = $1 ORDER BY id LIMIT 1', [first - 1]); if (anc && anc.hash !== row.prev_hash) return { ok: false, checked, seq: first, error: 'first archived record does not link to the retention anchor before it' }; }
        }
        if (row.seq !== expect) return { ok: false, checked, seq: row.seq, error: row.seq < expect ? `duplicate record #${row.seq} in the archive` : `gap in the archive: expected #${expect}, found #${row.seq}` };
        if (row.prev_hash !== prev) return { ok: false, checked, seq: row.seq, error: 'previous-hash link does not match' };
        if (recordHash(prev, row) !== row.hash) return { ok: false, checked, seq: row.seq, error: 'record content does not match its hash (changed in the archive)' };
        prev = row.hash; expect++; checked++;
      }
    }
    const last = expect == null ? null : expect - 1;
    const localFirst = await db.get('SELECT seq, prev_hash FROM records ORDER BY seq LIMIT 1');
    let joins = null;
    if (localFirst && first != null) {
      const lf = Number(localFirst.seq);
      if (lf > last + 1) return { ok: false, checked, seq: lf, error: `records #${last + 1} to #${lf - 1} are neither in local storage nor in the archive` };
      if (lf > first) { const f = await db.all('SELECT path, key_id, snapshot_id, min_seq, max_seq FROM lake_files WHERE min_seq <= $1 AND max_seq >= $1', [lf - 1]); const at = await run(`SELECT hash FROM lake WHERE seq = ${lf - 1}`, f); joins = !!at.length && at[0].hash === localFirst.prev_hash; if (!joins) return { ok: false, checked, seq: lf, error: `archive record #${lf - 1} does not link to local record #${lf}` }; }
      const both = await db.get('SELECT seq, hash FROM records WHERE seq = $1', [last]);
      if (both && both.hash !== prev) return { ok: false, checked, seq: last, error: `archive and local storage disagree on record #${last}` };
      if (joins == null) joins = true;
    }
    const enc = await db.get('SELECT count(*) FILTER (WHERE key_id IS NOT NULL)::int AS e, count(*)::int AS n FROM lake_files');
    return { ok: true, checked, firstSeq: first, lastSeq: last, joinsLocal: joins, files: enc.n, encryptedFiles: enc.e };
  }

  // Read and decrypt an Iceberg metadata object (used by tests and by support tooling).
  async function readMeta(uri) { const buf = await S3().get(keyOf(uri)); return vault && vault.isSealed(buf) ? vault.open(buf, keyOf(uri)) : buf; }

  return { configured, flushOnce, backlogCheck, start, stop, reset, status, scan, aggregate, archivedCounts, lit, archiveBoundary, verify, readMeta, metaUri, toLakeRow, hooks,
    get location() { return paths().location; } };
}
module.exports = { createLake, CATALOG };
