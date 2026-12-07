'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const { Readable } = require('stream');
const { boot, resetDb, sample, ADMIN, TEST_DB, ENC } = require('./helpers');
const { startFakeS3 } = require('./fake-s3');
const { parseCron, matches, nextRun } = require('./../src/cron');
const { encryptStream, decryptChunks, restore } = require('../src/backup');
const { generateKey, parseKeys } = require('../src/crypto');
const { loadConfig } = require('../src/config');
const { openDb } = require('../src/db');
const { makeCipher } = require('../src/crypto');
const { createStore } = require('../src/store');
const { makeRedactor } = require('../src/redact');

const SECRET = 'S3cr3tKeyForTestsOnly/' + crypto.randomBytes(12).toString('hex');
const BKEY = generateKey('bk1');

test('cron: fields, steps, ranges and next run', () => {
  assert.ok(matches(parseCron('0 2 * * *'), new Date('2026-12-06T02:00:00Z')));
  assert.ok(!matches(parseCron('0 2 * * *'), new Date('2026-12-06T02:01:00Z')));
  assert.ok(matches(parseCron('*/15 9-17 * * 1-5'), new Date('2026-12-07T09:45:00Z')));   // Monday
  assert.ok(!matches(parseCron('*/15 9-17 * * 1-5'), new Date('2026-12-06T09:45:00Z')));  // Sunday
  assert.equal(nextRun('30 3 * * *', new Date('2026-12-05T04:00:00Z')).toISOString(), '2026-12-06T03:30:00.000Z');
  for (const bad of ['', '* * * *', '61 * * * *', '*/0 * * * *', 'a b c d e']) assert.throws(() => parseCron(bad), /cron/);
});

test('backup file format: round trip, tamper and truncation are detected', async () => {
  const keys = parseKeys(BKEY); const data = crypto.randomBytes(3 * 1024 * 1024 + 123);
  const chunks = []; await new Promise((res, rej) => Readable.from([data]).pipe(encryptStream(keys[0])).on('data', (c) => chunks.push(c)).on('end', res).on('error', rej));
  const file = Buffer.concat(chunks); assert.ok(!file.includes(data.subarray(0, 64)));
  const read = async (buf) => { const out = []; for await (const p of decryptChunks(Readable.from([buf]), keys)) out.push(p); return Buffer.concat(out); };
  assert.ok((await read(file)).equals(data));
  const flipped = Buffer.from(file); flipped[flipped.length - 40] ^= 1;
  await assert.rejects(read(flipped), /altered|damaged/);
  await assert.rejects(read(file.subarray(0, file.length - 5000)), /truncated|damaged|altered/);
  await assert.rejects((async () => { for await (const _ of decryptChunks(Readable.from([file]), parseKeys(generateKey('other')))) { /* */ } })(), /not configured/);
});

test('Backblaze B2, Cloudflare R2, AWS S3 and MinIO resolve to the right endpoints', () => {
  const base = { DATABASE_URL: 'postgres://x@y/z' };
  const b2 = loadConfig({ ...base, OBS_BACKUP_PROVIDER: 'b2', OBS_BACKUP_S3_REGION: 'us-west-004' }).backup;
  assert.deepEqual([b2.provider, b2.endpoint, b2.region], ['b2', 'https://s3.us-west-004.backblazeb2.com', 'us-west-004']);
  const b2b = loadConfig({ ...base, OBS_BACKUP_S3_ENDPOINT: 'https://s3.eu-central-003.backblazeb2.com' }).backup;
  assert.deepEqual([b2b.provider, b2b.region], ['b2', 'eu-central-003']);
  const r2 = loadConfig({ ...base, OBS_BACKUP_PROVIDER: 'r2', OBS_BACKUP_R2_ACCOUNT_ID: 'acc123' }).backup;
  assert.deepEqual([r2.endpoint, r2.region], ['https://acc123.r2.cloudflarestorage.com', 'auto']);
  const s3 = loadConfig({ ...base, OBS_BACKUP_S3_REGION: 'eu-west-1' }).backup; assert.deepEqual([s3.provider, s3.endpoint, s3.region], ['s3', '', 'eu-west-1']);
  const mi = loadConfig({ ...base, OBS_BACKUP_PROVIDER: 'minio', OBS_BACKUP_S3_ENDPOINT: 'http://minio:9000' }).backup; assert.deepEqual([mi.provider, mi.region], ['minio', 'us-east-1']);
  assert.throws(() => loadConfig({ ...base, OBS_BACKUP_PROVIDER: 'b2', OBS_BACKUP_ENABLED: 'true' }), /Backblaze B2 needs/);
  assert.throws(() => loadConfig({ ...base, OBS_BACKUP_PROVIDER: 'nope' }), /OBS_BACKUP_PROVIDER/);
  assert.throws(() => loadConfig({ ...base, OBS_BACKUP_ENABLED: 'true', OBS_BACKUP_SCHEDULE: 'bad' }), /OBS_BACKUP_SCHEDULE/);
});

test('scheduled backup: encrypted upload, multipart, audit, rotation, restore into an empty database', async () => {
  const fake = await startFakeS3();
  const s = await boot({ OBS_BACKUP_ENABLED: 'true', OBS_BACKUP_PROVIDER: 'minio', OBS_BACKUP_S3_ENDPOINT: fake.url, OBS_BACKUP_S3_BUCKET: fake.bucket, OBS_BACKUP_S3_ACCESS_KEY_ID: fake.accessKeyId, OBS_BACKUP_S3_SECRET_ACCESS_KEY: SECRET,
    OBS_BACKUP_KEYS: BKEY, OBS_BACKUP_PART_BYTES: '65536', OBS_BACKUP_RETENTION_DAYS: '10', OBS_BACKUP_MIN_KEEP: '1' });
  try {
    const key = (await s.admin('POST', '/api/keys', { name: 'backup test' })).body.key;
    // enough data to need several multipart parts
    const turns = Array.from({ length: 120 }, (_, i) => ({ id: 't' + i, conversationId: 'conv-' + (i % 10), turn: i, actor: 'ana@example.com', model: { id: 'llama3.2:3b', provider: 'Meta' }, prompt: crypto.randomBytes(900).toString('hex'), response: crypto.randomBytes(900).toString('hex') }));
    assert.equal((await s.api('POST', '/v1/ingest', sample('bk-dev', { conversations: turns }), { authorization: 'Bearer ' + key })).status, 200);

    // settings: validation and roles
    assert.equal((await s.admin('PUT', '/api/backups/settings', { schedule: 'not cron' })).status, 400);
    assert.equal((await s.admin('PUT', '/api/backups/settings', { retentionDays: 0 })).status, 400);
    const st = await s.admin('PUT', '/api/backups/settings', { schedule: '15 3 * * *', retentionDays: 10, minKeep: 1 });
    assert.equal(st.status, 200); assert.equal(st.body.schedule, '15 3 * * *');
    const status = await s.admin('GET', '/api/backups');
    assert.equal(status.body.configured, true); assert.equal(status.body.destination.provider, 'minio'); assert.ok(status.body.nextRunAt);
    assert.ok(!JSON.stringify(status.body).includes(SECRET) && !JSON.stringify(status.body).includes(fake.accessKeyId), 'credentials are never returned');

    assert.equal((await s.admin('POST', '/api/backups/test')).status, 200);
    const run1 = await s.admin('POST', '/api/backups/run');
    assert.equal(run1.status, 200, run1.text); assert.equal(run1.body.chainVerified, true);
    const [name, obj] = [...fake.objects.entries()].find(([k]) => k.endsWith('.gtobk'));
    assert.match(name, /^gt-edge-audit\/gt-edge-audit-backup-.*\.gtobk$/);
    assert.ok(obj.multipart > 1, 'large backups use multipart upload');
    assert.equal(obj.meta['x-amz-meta-sha256'], crypto.createHash('sha256').update(obj.body).digest('hex'));
    assert.ok(!obj.body.includes('Acme') && !obj.body.includes('ana@example.com'), 'backup is encrypted before upload');

    // every run is in the audit log, and no credential appears anywhere
    const audit = (await s.admin('GET', '/api/audit?limit=200')).body.records;
    const kinds = audit.map((r) => r.kind);
    for (const k of ['backup.settings', 'backup.test', 'backup.run']) assert.ok(kinds.includes(k), k);
    assert.ok(!JSON.stringify(audit).includes(SECRET) && !JSON.stringify(fake.log).includes(SECRET), 'secret key is never written to the audit log or sent to the server');

    // rotation: the old backup goes, the newest stays (minKeep 1)
    obj.modified = new Date(Date.now() - 40 * 864e5);
    await s.admin('POST', '/api/backups/run');
    const left = [...fake.objects.keys()].filter((k) => k.endsWith('.gtobk'));
    assert.equal(left.length, 1); assert.notEqual(left[0], name);
    assert.ok((await s.admin('GET', '/api/audit?limit=200')).body.records.some((r) => r.kind === 'backup.rotate'));

    // roles
    const login = await s.api('POST', '/auth/login', { token: ADMIN }); assert.equal(login.status, 200);

    // restore into an empty database and verify the chain
    const file = [...fake.objects.values()].find((o) => o.body.length)?.body; assert.ok(file);
    const lastName = left[0]; const backup = fake.objects.get(lastName).body;
    const before = await s.admin('GET', '/api/overview'); const headAtBackup = (await s.sql('SELECT seq FROM records ORDER BY seq DESC LIMIT 1'))[0].seq;
    await s.stop();
    await resetDb();
    const env = { DATABASE_URL: TEST_DB, OBS_DB_SSLMODE: 'disable', OBS_ENCRYPTION_KEYS: ENC, OBS_BACKUP_KEYS: BKEY };
    const cfg = loadConfig(env); const db = await openDb(cfg); const store = createStore(db, makeCipher(cfg), cfg, makeRedactor(cfg));
    const tampered = Buffer.from(backup); tampered[tampered.length - 30] ^= 1;
    await assert.rejects(restore({ db, store, cfg, source: tampered }), /altered|damaged/);
    assert.equal((await db.get('SELECT count(*)::int AS n FROM records')).n, 0, 'a failed restore leaves nothing behind');
    const r = await restore({ db, store, cfg, source: backup });
    assert.equal(r.verify.ok, true, JSON.stringify(r.verify));
    assert.ok(r.counts.records >= 120 && r.counts.records <= headAtBackup);
    const turn = (await store.conversations({ conversationId: 'conv-3', limit: 5 }, 'admin')).turns[0];
    assert.equal(turn.model, 'llama3.2:3b'); assert.ok(turn.data.response.length > 1000);
    assert.equal((await store.verify()).ok, true);
    await assert.rejects(restore({ db, store, cfg, source: backup }), /empty database/);
    assert.ok((await store.search({ kind: 'backup.restore' })).records.length === 1);
    await db.close();
  } finally { await s.stop().catch(() => {}); await fake.close(); }
});

test('failed backup is audited without leaking credentials', async () => {
  const fake = await startFakeS3({ rejectAuth: true });
  const s = await boot({ OBS_BACKUP_PROVIDER: 'minio', OBS_BACKUP_S3_ENDPOINT: fake.url, OBS_BACKUP_S3_BUCKET: fake.bucket, OBS_BACKUP_S3_ACCESS_KEY_ID: fake.accessKeyId, OBS_BACKUP_S3_SECRET_ACCESS_KEY: SECRET, OBS_BACKUP_KEYS: BKEY });
  try {
    const r = await s.admin('POST', '/api/backups/run'); assert.equal(r.status, 500); assert.match(r.body.error, /HTTP 403/);
    assert.ok(!JSON.stringify(r.body).includes(SECRET));
    const rec = (await s.admin('GET', '/api/audit?kind=backup.failed')).body.records;
    assert.equal(rec.length, 1); assert.match(rec[0].message, /FAILED/); assert.ok(!JSON.stringify(rec).includes(SECRET));
    const st = await s.admin('GET', '/api/backups'); assert.equal(st.body.last.ok, false);
    const noCfg = await boot({ OBS_BACKUP_KEYS: BKEY });
    assert.equal((await noCfg.admin('PUT', '/api/backups/settings', { enabled: true })).status, 400);
    assert.equal((await noCfg.admin('POST', '/api/backups/run')).status, 500);
    await noCfg.stop();
  } finally { await s.stop().catch(() => {}); await fake.close(); }
});

test('settings API never exposes internal keys', async () => {
  const s = await boot();
  try {
    await s.api('POST', '/auth/login', { token: ADMIN });
    const set = await s.admin('GET', '/api/settings'); assert.deepEqual(Object.keys(set.body).sort(), ['legalHold', 'retentionDays', 'retentionUnit', 'retentionValue']);
    assert.ok(!JSON.stringify((await s.admin('GET', '/api/overview')).body).includes('cookie_secret'));
  } finally { await s.stop(); }
});

// Real S3-compatible server (MinIO, R2, B2 ...): TEST_S3_ENDPOINT, TEST_S3_BUCKET, TEST_S3_KEY_ID, TEST_S3_SECRET [, TEST_S3_PROVIDER, TEST_S3_REGION]
const REAL = process.env.TEST_S3_ENDPOINT;
test('real object storage (MinIO / B2 / R2): backup, list, rotate, restore', { skip: !REAL && 'TEST_S3_ENDPOINT not set' }, async () => {
  const s = await boot({ OBS_BACKUP_PROVIDER: process.env.TEST_S3_PROVIDER || 'minio', OBS_BACKUP_S3_ENDPOINT: REAL, OBS_BACKUP_S3_REGION: process.env.TEST_S3_REGION || '', OBS_BACKUP_S3_BUCKET: process.env.TEST_S3_BUCKET, OBS_BACKUP_S3_PREFIX: 'obs-test-' + Date.now(),
    OBS_BACKUP_S3_ACCESS_KEY_ID: process.env.TEST_S3_KEY_ID, OBS_BACKUP_S3_SECRET_ACCESS_KEY: process.env.TEST_S3_SECRET, OBS_BACKUP_KEYS: BKEY, OBS_BACKUP_MIN_KEEP: '1', OBS_BACKUP_RETENTION_DAYS: '1' });
  try {
    const key = (await s.admin('POST', '/api/keys', { name: 'real s3' })).body.key;
    await s.api('POST', '/v1/ingest', sample('real-dev'), { authorization: 'Bearer ' + key });
    assert.equal((await s.admin('POST', '/api/backups/test')).status, 200);
    const run = await s.admin('POST', '/api/backups/run'); assert.equal(run.status, 200, run.text);
    const listed = await s.admin('GET', '/api/backups'); assert.equal(listed.body.objects.length, 1); assert.equal(listed.body.objects[0].size, run.body.size);
    await s.backups.rotate({ subject: 'test' }); // nothing old enough
    const cfg = s.cfg; const { createS3 } = require('../src/s3'); const b = cfg.backup;
    const c = createS3({ endpoint: b.endpoint, region: b.region, bucket: b.bucket, prefix: b.prefix, accessKeyId: b.accessKeyId, secretAccessKey: b.secretAccessKey, pathStyle: b.pathStyle });
    const bytes = await c.get(run.body.object); assert.equal(bytes.length, run.body.size);
    await c.delete(run.body.object);
  } finally { await s.stop(); }
});
