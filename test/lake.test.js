'use strict';
// Streaming to object storage (Iceberg + Parquet), retention after confirmed upload, and the seamless local + archive query layer.
// Runs against the in-process fake S3 by default; set TEST_S3_ENDPOINT (+ TEST_S3_BUCKET, TEST_S3_KEY_ID, TEST_S3_SECRET) for a real
// S3-compatible store such as MinIO or SeaweedFS.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { boot, sample } = require('./helpers');
const { startFakeS3 } = require('./fake-s3');
const { loadConfig } = require('../src/config');
const { openDuck } = require('../src/duck');
const { createS3 } = require('../src/s3');

const REAL = process.env.TEST_S3_ENDPOINT;
const SECRET = 'fake-secret-' + crypto.randomBytes(12).toString('hex');
async function storage() {
  if (REAL) return { endpoint: REAL, bucket: process.env.TEST_S3_BUCKET, keyId: process.env.TEST_S3_KEY_ID, secret: process.env.TEST_S3_SECRET, close: async () => {} };
  const fake = await startFakeS3({ bucket: 'obs-lake' });
  return { endpoint: fake.url, bucket: fake.bucket, keyId: fake.accessKeyId, secret: SECRET, close: fake.close, fake };
}
const lakeEnv = (st, extra = {}) => ({ OBS_BACKUP_PROVIDER: 'minio', OBS_BACKUP_S3_ENDPOINT: st.endpoint, OBS_BACKUP_S3_BUCKET: st.bucket, OBS_BACKUP_S3_PREFIX: 'laketest-' + Date.now() + '-' + crypto.randomBytes(3).toString('hex'),
  OBS_BACKUP_S3_ACCESS_KEY_ID: st.keyId, OBS_BACKUP_S3_SECRET_ACCESS_KEY: st.secret, OBS_LAKE_ENABLED: 'true', OBS_LAKE_FLUSH_SECONDS: '3600', ...extra });
async function flush(s) { for (let i = 0; i < 50; i++) { const r = await s.lake.flushOnce(); if (!r.busy) return r; await new Promise((x) => setTimeout(x, 100)); } throw new Error('lake stayed busy'); }
const conv = (i, extra = {}) => ({ id: 'turn-' + i, ts: new Date(Date.now() - (1000 - i) * 1000).toISOString(), conversationId: 'conv-' + (i % 3), turn: i, actor: i % 2 ? 'ana@example.com' : 'ben@example.com',
  model: { id: i < 10 ? 'llama3.2:3b' : 'gemma-3-4b-it', provider: i < 10 ? 'Meta' : 'Google' }, prompt: `question ${i} about ${i === 3 ? 'the zebra contract' : 'invoices'}`, response: `answer ${i}`, promptTokens: 5, completionTokens: 3, ok: true, ...extra });

test('config: streaming settings and validation', () => {
  const base = { DATABASE_URL: 'postgres://x@y/z' };
  const c = loadConfig(base).lake; assert.equal(c.enabled, false); assert.equal(c.flushSeconds, 5); assert.equal(c.namespace, 'gt_edge'); assert.equal(c.table, 'audit_records');
  assert.throws(() => loadConfig({ ...base, OBS_LAKE_ENABLED: 'true' }), /object storage settings/);
  assert.throws(() => loadConfig({ ...base, OBS_LAKE_TENANT: 'bad tenant!' }), /OBS_LAKE_TENANT/);
  assert.throws(() => loadConfig({ ...base, OBS_LAKE_TABLE: 'Bad-Table' }), /OBS_LAKE_TABLE/);
});

test('local retention accepts days, weeks or months', async () => {
  const s = await boot();
  try {
    assert.equal((await s.admin('PUT', '/api/settings', { retentionValue: 2, retentionUnit: 'fortnights' })).status, 400);
    assert.equal((await s.admin('PUT', '/api/settings', { retentionValue: 121, retentionUnit: 'months' })).status, 400);
    let r = await s.admin('PUT', '/api/settings', { retentionValue: 3, retentionUnit: 'weeks' }); assert.equal(r.status, 200); assert.equal(r.body.retentionDays, 21);
    r = await s.admin('PUT', '/api/settings', { retentionValue: 6, retentionUnit: 'months' }); assert.equal(r.body.retentionUnit, 'months'); assert.equal(r.body.retentionValue, 6);
    const cut = s.store.retentionCutoff(r.body, Date.parse('2026-08-31T12:00:00Z')); assert.equal(cut.toISOString(), '2026-03-03T12:00:00.000Z');   // calendar months (Feb has no 31st)
    r = await s.admin('PUT', '/api/settings', { retentionDays: 45 }); assert.deepEqual([r.body.retentionValue, r.body.retentionUnit, r.body.retentionDays], [45, 'days', 45]);   // 0.1/0.2 clients
  } finally { await s.stop(); }
});

test('streaming: Iceberg commit, archive purge only after upload, seamless queries across local and archive, lake verify', async () => {
  const st = await storage();
  const s = await boot(lakeEnv(st));
  try {
    const key = (await s.admin('POST', '/api/keys', { name: 'lake' })).body.key;
    const send = (body) => s.api('POST', '/v1/ingest', body, { authorization: 'Bearer ' + key });
    assert.equal((await send(sample('lake-dev-1', { conversations: Array.from({ length: 12 }, (_, i) => conv(i)) }))).status, 200);

    // 1. commit: data files per partition, catalog row in the server's Postgres, watermark = last uploaded record
    const f1 = await flush(s); assert.equal(f1.committed, 1); assert.ok(f1.files >= 4); assert.equal(f1.encrypted, true); assert.match(f1.keyId, /^sk\d{8}[0-9a-f]{6}$/);
    assert.equal(f1.records, f1.watermark);
    await flush(s);   // the key-creation audit entry written during the first commit
    assert.equal((await flush(s)).records, 0, 'nothing is committed twice');
    const head1 = Number((await s.sql('SELECT watermark FROM lake_state WHERE id = 1'))[0].watermark);
    const cat = await s.sql('SELECT catalog_name, table_namespace, table_name, metadata_location FROM iceberg_tables');
    assert.equal(cat.length, 1); assert.match(cat[0].metadata_location, /\/metadata\/v\d+\.metadata\.json$/);
    const files = await s.sql('SELECT path, tenant, type, record_date, record_count, key_id FROM lake_files');
    assert.ok(files.every((x) => /\/data\/tenant=default\/ts_day=\d{4}-\d{2}-\d{2}\/type=[a-z]+\/[^/]+-sk\d{8}[0-9a-f]{6}\.parquet$/.test(x.path)), 'partitioned layout, key id in the name');
    assert.ok(files.every((x) => x.key_id && x.path.endsWith('-' + x.key_id + '.parquet')), 'every file is encrypted');
    assert.equal(files.reduce((a, x) => a + Number(x.record_count), 0), head1);

    // 2. server-side encryption: nothing readable in the bucket without the server's keys
    const raw = createS3({ endpoint: s.cfg.backup.endpoint, region: s.cfg.backup.region, bucket: s.cfg.backup.bucket, prefix: '', accessKeyId: st.keyId, secretAccessKey: st.secret, pathStyle: true });
    const keyOf = (u) => u.replace(/^s3:\/\/[^/]+\//, '');
    for (const f of files) {
      const body = Buffer.from(await raw.get(keyOf(f.path)));
      assert.equal(body.subarray(-4).toString(), 'PARE', 'Parquet with encrypted footer');
      for (const word of ['zebra', 'invoices', 'ana@example.com', 'lake-dev-1', 'llama3.2']) assert.ok(!body.includes(word), `no plaintext "${word}" in ${f.path}`);
    }
    const metaRaw = Buffer.from(await raw.get(keyOf(cat[0].metadata_location)));
    assert.equal(metaRaw.subarray(0, 4).toString(), 'GTE1'); assert.ok(!metaRaw.includes('audit_records') && !metaRaw.includes('format-version'), 'table metadata is encrypted');
    const metaPlain = JSON.parse((await s.lake.readMeta(cat[0].metadata_location)).toString());
    assert.equal(metaPlain['format-version'], 2); assert.match(metaPlain.properties['gt.encryption'], /server-side/);
    const manifestList = metaPlain.snapshots[metaPlain.snapshots.length - 1]['manifest-list'];
    assert.equal(Buffer.from(await raw.get(keyOf(manifestList))).subarray(0, 4).toString(), 'GTE1', 'manifest list is encrypted');
    assert.ok((await s.lake.readMeta(manifestList)).subarray(0, 4).equals(Buffer.from('Obj\x01', 'latin1')), 'decrypts to an Avro file');
    const keyring = JSON.parse(Buffer.from(await raw.get(s.cfg.backup.prefix + '/lake/_keys/keyring.json')).toString());
    assert.equal(keyring.keys[0].kid, f1.keyId); assert.match(keyring.keys[0].wrapped, /^enc:v1:/, 'keyring holds wrapped keys only');
    const d = await openDuck(s.cfg, { s3: true });
    try {
      await assert.rejects(d.con.runAndReadAll(`SELECT count(*) FROM read_parquet('${files[0].path}')`), /encrypted/);
      await assert.rejects(d.con.runAndReadAll(`SELECT count(*) FROM iceberg_scan('${cat[0].metadata_location}')`));
    } finally { d.close(); }

    // 3. new records that are NOT uploaded yet; retention must keep them locally
    assert.equal((await send({ ...sample('lake-dev-1', { conversations: Array.from({ length: 4 }, (_, i) => conv(100 + i, { conversationId: 'conv-0' })) }), events: [], logs: [], metrics: [] })).status, 200);
    const head2 = Number((await s.sql('SELECT seq FROM chain_head WHERE id = 1'))[0].seq);
    await s.admin('PUT', '/api/settings', { retentionValue: 1, retentionUnit: 'days' });
    const p = await s.store.purge(null, Date.now() + 10 * 86400e3);
    assert.ok(p.removed > 0); assert.ok(p.throughSeq <= head1, 'never purges above the upload watermark');
    const localMin = Number((await s.sql('SELECT min(seq) AS m FROM records'))[0].m);
    assert.ok(localMin > 1 && localMin <= head2);
    const anchor = (await s.sql('SELECT reason FROM chain_anchors ORDER BY id DESC LIMIT 1'))[0];
    assert.match(anchor.reason, /archived in object storage/);

    // 4. one query layer: results span archive + local with no duplicates or gaps, paging crosses the boundary
    const all = []; let before = null;
    for (;;) { const r = await s.admin('GET', '/api/records?limit=7' + (before ? '&beforeSeq=' + before : '')); assert.equal(r.status, 200); all.push(...r.body.records); if (!r.body.nextBeforeSeq) break; before = r.body.nextBeforeSeq; }
    const seqs = all.map((x) => Number(x.seq));
    assert.equal(new Set(seqs).size, seqs.length, 'no duplicates');
    const headNow = seqs[0]; assert.ok(headNow >= head2);   // (reads are audited, so the head moves while paging)
    assert.deepEqual(seqs, Array.from({ length: headNow }, (_, i) => headNow - i), 'every record from newest to #1, across local and archive');
    assert.ok(seqs.some((q) => q < localMin) && seqs.some((q) => q >= localMin));
    const archivedTurn = all.find((x) => Number(x.seq) < localMin && x.type === 'conversation');
    assert.equal(typeof archivedTurn.data, 'object'); assert.ok(archivedTurn.data.messages, 'archived records come back in the normal shape');
    // filters and time ranges apply to both
    const convs = (await s.admin('GET', '/api/records?type=conversation&limit=1000')).body.records;
    assert.equal(convs.length, 16); assert.ok(convs.every((x) => x.type === 'conversation'));
    const ana = (await s.admin('GET', '/api/records?type=conversation&actor=ana@example.com&limit=1000')).body.records; assert.equal(ana.length, convs.filter((x) => x.actor === 'ana@example.com').length);
    const since = new Date(Date.now() - 995 * 1000).toISOString(); const until = new Date(Date.now() - 991 * 1000).toISOString();
    const ranged = (await s.admin('GET', `/api/records?type=conversation&since=${since}&until=${until}&limit=1000`)).body.records;
    assert.ok(ranged.length >= 3 && ranged.length <= 5, 'time range filter on archived data: ' + ranged.length);
    // a conversation thread that has turns in both places reads as one, in order
    const thread = (await s.admin('GET', '/api/conversations/conv-0')).body.turns;
    assert.ok(thread.some((t) => Number(t.seq) < localMin) && thread.some((t) => Number(t.seq) >= localMin));
    for (let i = 1; i < thread.length; i++) assert.ok(new Date(thread[i].ts) >= new Date(thread[i - 1].ts));
    // text search reaches archived conversations; security role still never sees archived text
    const hit = (await s.admin('GET', '/api/conversations?q=zebra')).body.turns; assert.equal(hit.length, 1); assert.match(hit[0].id, /turn-3$/); assert.ok(Number(hit[0].seq) < localMin, 'found in the archive');
    const sec = await s.store.conversations({ limit: 500 }, 'security'); assert.ok(sec.turns.length === 16 && sec.turns.every((t) => t.data.contentHidden && !t.data.messages && !t.data.response));
    assert.ok(!JSON.stringify(sec).includes('zebra'));
    await assert.rejects(s.store.conversations({ q: 'zebra' }, 'security'), /auditor or admin/);
    // models, overview and export include archived data
    const m = (await s.admin('GET', '/api/models')).body.used; assert.equal(m.reduce((a, x) => a + x.turns, 0), 16);
    const ov = (await s.admin('GET', '/api/overview')).body; assert.ok(ov.records >= headNow && ov.records === Number((await s.sql('SELECT seq FROM chain_head WHERE id = 1'))[0].seq)); assert.equal(ov.conversations, 16);
    const ex = await s.admin('GET', '/api/export'); assert.equal(ex.status, 200);
    const exSeqs = ex.body.records.map((x) => Number(x.seq)); assert.equal(exSeqs[0], 1); assert.equal(new Set(exSeqs).size, exSeqs.length);
    assert.ok(exSeqs.length >= headNow - 1);

    // 5. upload the rest, then verify the whole chain: archive + local, joined
    await flush(s);
    const v = (await s.admin('GET', '/api/verify')).body; assert.equal(v.ok, true, JSON.stringify(v)); assert.ok(v.archive.checked >= head2); assert.equal(v.archive.joinsLocal, true);
    const lakeStatus = (await s.admin('GET', '/api/lake')).body; assert.equal(lakeStatus.backlog <= 2, true); assert.ok(lakeStatus.files > 0);
    assert.ok(!JSON.stringify(lakeStatus).includes(st.secret), 'no credentials in status');

    // 6. tampering with encrypted archive files is detected: flipped byte, attacker-written replacement, swapped files
    const conv2 = await s.sql("SELECT path FROM lake_files WHERE type = 'conversation' ORDER BY min_seq LIMIT 2");
    const target = keyOf(conv2[0].path); const original = Buffer.from(await raw.get(target));
    const verifyNow = async () => { s.lake.reset(); return (await s.admin('GET', '/api/verify')).body; };
    const flipped = Buffer.from(original); flipped[Math.floor(flipped.length / 2)] ^= 0x01; await raw.put(target, flipped);
    let bad = await verifyNow(); assert.equal(bad.ok, false); assert.match(bad.archive.error, /failed decryption\/authentication/); assert.equal(bad.archive.file, conv2[0].path);
    const w = await openDuck(s.cfg, { s3: false }); const forged = path.join(os.tmpdir(), 'forged-' + Date.now() + '.parquet');
    try { await w.con.run(`COPY (SELECT 1::BIGINT AS seq, 'forged' AS message) TO '${forged}' (FORMAT parquet)`); } finally { w.close(); }
    await raw.put(target, fs.readFileSync(forged)); fs.unlinkSync(forged);
    bad = await verifyNow(); assert.equal(bad.ok, false, 'attacker-written replacement detected');
    if (conv2[1]) { await raw.put(target, Buffer.from(await raw.get(keyOf(conv2[1].path)))); bad = await verifyNow(); assert.equal(bad.ok, false, 'swapped file detected'); }
    await raw.put(target, original);
    const good = await verifyNow(); assert.equal(good.ok, true, 'original restored verifies again: ' + JSON.stringify(good.archive));
    await raw.put(target, flipped); await verifyNow();
    const auditRow = (await s.admin('GET', '/api/audit?limit=50')).body.records.find((x) => x.kind === 'verify' && x.data && x.data.ok === false);
    assert.ok(auditRow, 'failed verify is audited');
  } finally { await s.stop(); await st.close(); }
});

test('streaming failures and backlog are audited, without credentials', async () => {
  const st = await storage();
  const s = await boot(lakeEnv({ ...st, secret: 'wrong-' + SECRET, bucket: 'no-such-bucket-' + crypto.randomBytes(3).toString('hex') }, { OBS_LAKE_BACKLOG_ALERT_RECORDS: '1' }));
  try {
    const key = (await s.admin('POST', '/api/keys', { name: 'lake' })).body.key;
    await s.api('POST', '/v1/ingest', sample('lake-dev-3'), { authorization: 'Bearer ' + key });
    await assert.rejects(s.lake.flushOnce(), /./);
    await s.lake.backlogCheck();
    const audit = (await s.admin('GET', '/api/audit?limit=100')).body.records;
    const failed = audit.find((x) => x.kind === 'lake.failed'); const backlog = audit.find((x) => x.kind === 'lake.backlog');
    assert.ok(failed, 'lake.failed audited'); assert.ok(backlog, 'lake.backlog audited'); assert.ok(backlog.data.backlog >= 1);
    assert.ok(!JSON.stringify(audit).includes(SECRET), 'secret never in the audit log');
    const status = (await s.admin('GET', '/api/lake')).body; assert.ok(status.lastError); assert.ok(status.failingSince); assert.equal(status.watermark, 0);
    // retention does not remove anything that is not uploaded
    await s.admin('PUT', '/api/settings', { retentionValue: 1, retentionUnit: 'days' });
    assert.equal((await s.store.purge(null, Date.now() + 10 * 86400e3)).removed, 0);
    // non-admins cannot read lake status
  } finally { await s.stop(); await st.close(); }
});

test('streams automatically every few seconds, exactly once under concurrent flushes, and refuses to archive a changed record', async () => {
  const st = await storage();
  const s = await boot(lakeEnv(st, { OBS_LAKE_FLUSH_SECONDS: '1' }));
  try {
    const key = (await s.admin('POST', '/api/keys', { name: 'lake' })).body.key;
    await s.api('POST', '/v1/ingest', sample('lake-dev-4'), { authorization: 'Bearer ' + key });
    const head = Number((await s.sql('SELECT seq FROM chain_head WHERE id = 1'))[0].seq);
    let wm = 0; for (let i = 0; i < 100 && wm < head; i++) { await new Promise((r) => setTimeout(r, 100)); wm = Number((await s.sql('SELECT watermark FROM lake_state WHERE id = 1'))[0].watermark); }
    assert.ok(wm >= head, 'background streaming reached the head within 10 s');
    await s.api('POST', '/v1/ingest', sample('lake-dev-4', { conversations: [conv(500)], events: [], logs: [], metrics: [] }), { authorization: 'Bearer ' + key });
    const results = await Promise.all([s.lake.flushOnce().catch((e) => ({ error: e.message })), s.lake.flushOnce().catch((e) => ({ error: e.message })), s.lake.flushOnce().catch((e) => ({ error: e.message }))]);
    assert.ok(results.filter((r) => r.busy).length >= 1, 'concurrent flushes are serialized');
    await flush(s);
    const dup = await s.sql('SELECT count(*) AS n FROM (SELECT min_seq FROM lake_files GROUP BY min_seq, type HAVING count(*) > 1) x');
    assert.equal(Number(dup[0].n), 0);
    const total = await s.sql('SELECT coalesce(sum(record_count),0) AS n, max(max_seq) AS m FROM lake_files');
    assert.equal(Number(total[0].n), Number(total[0].m), 'each record archived exactly once');
    // a record changed in the database after it was written is never archived
    s.lake.stop();
    await s.api('POST', '/v1/ingest', sample('lake-dev-4', { conversations: [conv(501)], events: [], logs: [], metrics: [] }), { authorization: 'Bearer ' + key });
    await s.sql('ALTER TABLE records DISABLE TRIGGER USER');
    await s.sql("UPDATE records SET actor = 'mallory@example.com' WHERE seq = (SELECT max(seq) FROM records WHERE type = 'conversation')");
    await s.sql('ALTER TABLE records ENABLE TRIGGER USER');
    await assert.rejects(s.lake.flushOnce(), /does not match its hash/);
    const failed = (await s.admin('GET', '/api/audit?limit=50')).body.records.find((x) => x.kind === 'lake.failed');
    assert.ok(failed && failed.data.integrity === true);
  } finally { await s.stop(); await st.close(); }
});

test('a retention period saved by 0.2 (days only) is kept after the upgrade', async () => {
  const s = await boot({ OBS_LOCAL_RETENTION: '6 months' });
  try {
    assert.deepEqual([(await s.admin('GET', '/api/settings')).body.retentionValue, (await s.admin('GET', '/api/settings')).body.retentionUnit], [6, 'months']);
    await s.sql(`INSERT INTO settings (key, value) VALUES ('retentionDays', '90'::jsonb) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`);
    const st = (await s.admin('GET', '/api/settings')).body; assert.deepEqual([st.retentionValue, st.retentionUnit, st.retentionDays], [90, 'days', 90]);
  } finally { await s.stop(); }
});
