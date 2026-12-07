'use strict';
// Server-side encryption of everything written to object storage: key rotation, re-wrapping after a master key
// rotation, automatic rotation, crash safety of commits, fail-closed behaviour and key secrecy.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const pg = require('pg');
const { boot, sample } = require('./helpers');
const { startFakeS3 } = require('./fake-s3');
const { start } = require('../src/server');
const { generateKey } = require('../src/crypto');
const { openDuck } = require('../src/duck');

const SECRET = 'fake-secret-' + crypto.randomBytes(12).toString('hex');
const TEST_DB = process.env.TEST_DATABASE_URL || 'postgres://obs@127.0.0.1:55432/obs_test';
const storageEnv = (fake, extra = {}) => ({ OBS_BACKUP_PROVIDER: 'minio', OBS_BACKUP_S3_ENDPOINT: fake.url, OBS_BACKUP_S3_BUCKET: fake.bucket, OBS_BACKUP_S3_PREFIX: 'enc-' + crypto.randomBytes(3).toString('hex'),
  OBS_BACKUP_S3_ACCESS_KEY_ID: fake.accessKeyId, OBS_BACKUP_S3_SECRET_ACCESS_KEY: SECRET, OBS_LAKE_ENABLED: 'true', OBS_LAKE_FLUSH_SECONDS: '3600', ...extra });
async function flush(s) { for (let i = 0; i < 50; i++) { const r = await s.lake.flushOnce(); if (!r.busy) return r; await new Promise((x) => setTimeout(x, 100)); } throw new Error('busy'); }
async function drain(s) { let r; do { r = await flush(s); } while (r.records); }
const turns = (from, n, conv = 'c-1') => Array.from({ length: n }, (_, i) => ({ id: 't' + (from + i), ts: new Date(Date.now() - (500 - from - i) * 1000).toISOString(), conversationId: conv, turn: from + i, actor: 'ana@example.com', model: { id: 'm1', provider: 'P' }, prompt: 'secret prompt ' + (from + i), response: 'secret answer ' + (from + i) }));

test('rotation: new files use the new key, older files stay readable, events audited, no key material anywhere', async () => {
  const fake = await startFakeS3({ bucket: 'obs-enc' });
  const s = await boot(storageEnv(fake));
  try {
    const key = (await s.admin('POST', '/api/keys', { name: 'k' })).body.key;
    const send = (b) => s.api('POST', '/v1/ingest', b, { authorization: 'Bearer ' + key });
    await send(sample('e-1', { conversations: turns(0, 5) })); await drain(s);
    const k1 = (await s.sql('SELECT DISTINCT key_id FROM lake_files'))[0].key_id;
    const rot = await s.admin('POST', '/api/encryption/rotate'); assert.equal(rot.status, 200); assert.equal(rot.body.from, k1); assert.notEqual(rot.body.to, k1);
    await send({ ...sample('e-1', { conversations: turns(5, 5) }), events: [], logs: [], metrics: [] }); await drain(s);
    const kids = (await s.sql('SELECT key_id, count(*)::int AS n FROM lake_files GROUP BY key_id')).map((r) => r.key_id).sort();
    assert.deepEqual(kids, [k1, rot.body.to].sort(), 'files under both keys');
    // purge everything local that is archived, then read it all back through the normal search
    await s.admin('PUT', '/api/settings', { retentionValue: 1, retentionUnit: 'days' });
    const p = await s.store.purge(null, Date.now() + 10 * 86400e3); assert.ok(p.removed > 5);
    const convs = (await s.admin('GET', '/api/conversations?limit=100')).body.turns; assert.equal(convs.length, 10);
    assert.ok(convs.some((t) => t.data.response === 'secret answer 0') && convs.some((t) => t.data.response === 'secret answer 9'), 'decrypted transparently across keys');
    await drain(s);
    const v = (await s.admin('GET', '/api/verify')).body; assert.equal(v.ok, true, JSON.stringify(v)); assert.equal(v.archive.encryptedFiles, v.archive.files);
    // key listing and events
    const e = (await s.admin('GET', '/api/encryption')).body;
    assert.equal(e.keys.length, 2); assert.equal(e.keys.filter((k) => k.active).length, 1); assert.equal(e.keys.find((k) => k.kid === k1).active, false);
    assert.ok(e.masterKey.kid);
    const audit = (await s.admin('GET', '/api/audit?limit=200')).body.records;
    assert.ok(audit.some((x) => x.kind === 'storage_key.create')); assert.ok(audit.some((x) => x.kind === 'storage_key.rotate' && x.data.to === rot.body.to));
    // no key material in API responses, the audit log or the database outside the wrapped column
    const material = await Promise.all([k1, rot.body.to].map((kid) => s.vault.load(kid)));
    const haystacks = [JSON.stringify(e), JSON.stringify(audit), JSON.stringify(await s.sql("SELECT key, value FROM settings")), JSON.stringify(await s.sql('SELECT * FROM lake_files')), JSON.stringify(await s.sql('SELECT wrapped FROM storage_keys'))];
    for (const m of material) for (const form of [m.toString('base64'), m.toString('hex'), m.toString('base64url')]) for (const h of haystacks) assert.ok(!h.includes(form), 'key material leaked');
    for (const [, o] of fake.objects) for (const m of material) assert.ok(!o.body.includes(m) && !o.body.includes(Buffer.from(m.toString('base64'))), 'key material in the bucket');
    // wrong roles cannot manage keys
    assert.equal((await s.api('POST', '/api/encryption/rotate')).status, 401);
  } finally { await s.stop(); await fake.close(); }
});

test('automatic rotation after the configured number of days', async () => {
  const fake = await startFakeS3({ bucket: 'obs-enc' });
  const s = await boot(storageEnv(fake));
  try {
    const key = (await s.admin('POST', '/api/keys', { name: 'k' })).body.key;
    await s.api('POST', '/v1/ingest', sample('e-2'), { authorization: 'Bearer ' + key }); await drain(s);
    assert.equal((await s.admin('PUT', '/api/encryption/settings', { autoRotateDays: -1 })).status, 400);
    assert.equal((await s.admin('PUT', '/api/encryption/settings', { autoRotateDays: 30 })).body.autoRotateDays, 30);
    await s.sql("UPDATE storage_keys SET created_at = now() - interval '31 days'");
    await s.api('POST', '/v1/ingest', { ...sample('e-2', { conversations: turns(50, 2) }), events: [], logs: [], metrics: [] }, { authorization: 'Bearer ' + key }); await drain(s);
    const ks = await s.sql('SELECT kid, retired_at FROM storage_keys ORDER BY created_at'); assert.equal(ks.length, 2); assert.ok(ks[0].retired_at); assert.ok(!ks[1].retired_at);
    const rot = (await s.admin('GET', '/api/audit?limit=100')).body.records.find((x) => x.kind === 'storage_key.rotate');
    assert.equal(rot.actor, 'key-manager'); assert.equal(rot.data.reason, 'automatic rotation');
  } finally { await s.stop(); await fake.close(); }
});

test('crash safety: a commit interrupted after upload is repeated once; orphan files are never read', async () => {
  const fake = await startFakeS3({ bucket: 'obs-enc' });
  const s = await boot(storageEnv(fake));
  try {
    const key = (await s.admin('POST', '/api/keys', { name: 'k' })).body.key;
    await s.api('POST', '/v1/ingest', sample('e-3', { conversations: turns(0, 6) }), { authorization: 'Bearer ' + key });
    for (const hook of ['afterDataUpload', 'beforeCommit']) {
      s.lake.hooks[hook] = async () => { throw new Error('simulated crash (' + hook + ')'); };
      await assert.rejects(s.lake.flushOnce(), /simulated crash/);
      delete s.lake.hooks[hook];
      assert.equal(Number((await s.sql('SELECT watermark FROM lake_state WHERE id = 1'))[0].watermark), 0, 'nothing committed');
      assert.equal(Number((await s.sql('SELECT count(*) AS n FROM lake_files'))[0].n), 0);
    }
    const orphans = [...fake.objects.keys()].filter((k) => k.endsWith('.parquet')).length; assert.ok(orphans > 0, 'uploads happened before the crash');
    await drain(s);
    const head = Number((await s.sql('SELECT watermark FROM lake_state WHERE id = 1'))[0].watermark);
    const t = (await s.sql('SELECT coalesce(sum(record_count),0) AS n, count(DISTINCT min_seq) AS d, count(*) AS f FROM lake_files'))[0];
    assert.equal(Number(t.n), head, 'every record exactly once'); assert.equal(Number(t.d), Number(t.f));
    assert.ok([...fake.objects.keys()].filter((k) => k.endsWith('.parquet')).length > Number(t.f), 'orphans remain unreferenced in the bucket');
    const v = (await s.admin('GET', '/api/verify')).body; assert.equal(v.ok, true, JSON.stringify(v));
    const failed = (await s.admin('GET', '/api/audit?limit=100')).body.records.filter((x) => x.kind === 'lake.failed'); assert.ok(failed.length >= 1);
    assert.ok((await s.admin('GET', '/api/audit?limit=100')).body.records.some((x) => x.kind === 'lake.recovered'));
  } finally { await s.stop(); await fake.close(); }
});

test('fail closed: without the master key nothing is uploaded', async () => {
  const fake = await startFakeS3({ bucket: 'obs-enc' });
  const s = await boot({ ...storageEnv(fake), OBS_ENCRYPTION_KEYS: '', OBS_REQUIRE_ENCRYPTION: 'false' });
  try {
    const key = (await s.admin('POST', '/api/keys', { name: 'k' })).body.key;
    await s.api('POST', '/v1/ingest', sample('e-4'), { authorization: 'Bearer ' + key });
    await assert.rejects(s.lake.flushOnce(), /master key/);
    assert.equal([...fake.objects.keys()].length, 0, 'no object written');
    assert.equal((await s.admin('GET', '/api/lake')).body.encryption, 'missing master key');
  } finally { await s.stop(); await fake.close(); }
});

test('master key rotation: storage keys are re-wrapped and the archive stays readable', async () => {
  const fake = await startFakeS3({ bucket: 'obs-enc' });
  const oldKey = generateKey('m1'); const newKey = generateKey('m2'); const admin = 'adm-' + crypto.randomBytes(8).toString('hex');
  const env = { DATABASE_URL: TEST_DB, OBS_DB_SSLMODE: 'disable', OBS_PORT: '0', OBS_HOST: '127.0.0.1', OBS_ADMIN_TOKEN: admin, OBS_LOG_LEVEL: 'error', ...storageEnv(fake) };
  const c = new pg.Client({ connectionString: TEST_DB }); await c.connect(); await c.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public;'); await c.end();
  const api = (srv, m, p, b) => fetch(`http://127.0.0.1:${srv.port}${p}`, { method: m, headers: { authorization: 'Bearer ' + admin, 'content-type': 'application/json' }, body: b ? JSON.stringify(b) : undefined }).then(async (r) => ({ status: r.status, body: await r.json() }));
  let s = await start({ ...env, OBS_ENCRYPTION_KEYS: oldKey }, { quiet: true });
  try {
    const key = (await api(s, 'POST', '/api/keys', { name: 'k' })).body.key;
    await fetch(`http://127.0.0.1:${s.port}/v1/ingest`, { method: 'POST', headers: { authorization: 'Bearer ' + key, 'content-type': 'application/json' }, body: JSON.stringify(sample('e-5', { conversations: turns(0, 3) })) });
    await drain(s);
  } finally { await s.stop(); }
  s = await start({ ...env, OBS_ENCRYPTION_KEYS: newKey + ',' + oldKey }, { quiet: true });   // m2 now encrypts, m1 still decrypts
  try {
    let e = (await api(s, 'GET', '/api/encryption')).body; assert.equal(e.masterKey.kid, 'm2'); assert.ok(e.keys.every((k) => k.needsRewrap));
    const r = (await api(s, 'POST', '/api/encryption/rewrap')).body; assert.equal(r.rewrapped, 1);
    e = (await api(s, 'GET', '/api/encryption')).body; assert.ok(e.keys.every((k) => !k.needsRewrap && k.masterKeyId === 'm2'));
  } finally { await s.stop(); }
  s = await start({ ...env, OBS_ENCRYPTION_KEYS: newKey }, { quiet: true });   // old master key removed entirely
  try {
    // the archive needs only the re-wrapped storage keys; local database records written under m1 still need m1
    // (they are append-only and are not re-encrypted), which is why old master keys stay listed until retention removes them
    const v = (await api(s, 'GET', '/api/verify')).body; assert.equal(v.archive.ok, true, JSON.stringify(v)); assert.ok(v.archive.checked > 0); assert.equal(v.archive.encryptedFiles, v.archive.files);
    assert.match(v.error || '', /"m1" is not configured/);
    assert.ok((await api(s, 'GET', '/api/audit?limit=100')).body.records.some((x) => x.kind === 'storage_key.rewrap'));
  } finally { await s.stop(); await fake.close(); }
});

test('OBS_LAKE_ENCRYPTION=false keeps the 0.3.0 plain format for direct reads by external engines', async () => {
  const fake = await startFakeS3({ bucket: 'obs-enc' });
  const s = await boot(storageEnv(fake, { OBS_LAKE_ENCRYPTION: 'false' }));
  try {
    const key = (await s.admin('POST', '/api/keys', { name: 'k' })).body.key;
    await s.api('POST', '/v1/ingest', sample('e-6'), { authorization: 'Bearer ' + key }); await drain(s);
    assert.equal(Number((await s.sql('SELECT count(*) AS n FROM lake_files WHERE key_id IS NOT NULL'))[0].n), 0);
    const meta = (await s.sql('SELECT metadata_location FROM iceberg_tables'))[0].metadata_location;
    const d = await openDuck(s.cfg, { s3: true });
    try { const n = (await d.con.runAndReadAll(`SELECT count(*) AS n FROM iceberg_scan('${meta}')`)).getRowObjectsJS()[0].n; assert.ok(Number(n) > 0); } finally { d.close(); }
    assert.equal((await s.admin('GET', '/api/encryption')).body.archiveEncryption, 'off (OBS_LAKE_ENCRYPTION=false)');
  } finally { await s.stop(); await fake.close(); }
});

test('recovery and tamper: the bucket keyring plus the master key decrypt the archive; changed or moved metadata is rejected', async () => {
  const fake = await startFakeS3({ bucket: 'obs-enc' });
  const s = await boot(storageEnv(fake));
  try {
    const key = (await s.admin('POST', '/api/keys', { name: 'k' })).body.key;
    await s.api('POST', '/v1/ingest', sample('e-7', { conversations: turns(0, 4) }), { authorization: 'Bearer ' + key }); await drain(s);
    const ringKey = [...fake.objects.keys()].find((k) => k.endsWith('_keys/keyring.json'));
    const ring = JSON.parse(fake.objects.get(ringKey).body.toString());
    const { makeCipher } = require('../src/crypto'); const { ENC } = require('./helpers');
    const master = makeCipher({ encryptionKeys: ENC, requireEncryption: true });   // only the master key, no database
    const f = (await s.sql("SELECT path, key_id FROM lake_files WHERE type = 'conversation' LIMIT 1"))[0];
    const dataKey = master.decrypt(ring.keys.find((k) => k.kid === f.key_id).wrapped);
    const d = await openDuck(s.cfg, { s3: true });
    try {
      await d.con.run(`PRAGMA add_parquet_key('${f.key_id}', '${dataKey}')`);
      const rows = (await d.con.runAndReadAll(`SELECT count(*) AS n FROM read_parquet('${f.path}', encryption_config = {footer_key: '${f.key_id}'})`)).getRowObjectsJS();
      assert.ok(Number(rows[0].n) > 0, 'archive recoverable from bucket keyring + master key');
    } finally { d.close(); }
    // sealed metadata: a flipped byte, or a valid file copied to another name, fails authentication
    const metaUri = (await s.sql('SELECT metadata_location FROM iceberg_tables'))[0].metadata_location;
    const mk = metaUri.replace(/^s3:\/\/[^/]+\//, ''); const orig = fake.objects.get(mk).body;
    assert.equal(JSON.parse((await s.lake.readMeta(metaUri)).toString())['format-version'], 2);
    const bad = Buffer.from(orig); bad[bad.length - 20] ^= 1; fake.objects.get(mk).body = bad;
    await assert.rejects(s.lake.readMeta(metaUri), /failed authentication/);
    fake.objects.get(mk).body = orig;
    const other = [...fake.objects.keys()].find((k) => /snap-.*\.avro$/.test(k)); fake.objects.get(mk).body = fake.objects.get(other).body;
    await assert.rejects(s.lake.readMeta(metaUri), /failed authentication/);
    fake.objects.get(mk).body = orig;
  } finally { await s.stop(); await fake.close(); }
});

test('command line: lake-status and verify-lake read the encrypted archive with storage set in the console', async () => {
  const { execFile } = require('child_process'); const { ENC, TEST_DB: DB } = require('./helpers');
  const fake = await startFakeS3({ bucket: 'obs-enc' });
  const s = await boot();
  try {
    assert.equal((await s.admin('PUT', '/api/storage', { provider: 'minio', endpoint: fake.url, bucket: fake.bucket, prefix: 'cli', accessKeyId: fake.accessKeyId, secretAccessKey: SECRET })).status, 200);
    assert.equal((await s.admin('PUT', '/api/lake/settings', { enabled: true, flushSeconds: 3600 })).status, 200);
    await s.api('POST', '/v1/ingest', sample('cli-1'), { authorization: 'Bearer ' + (await s.admin('POST', '/api/keys', { name: 'k' })).body.key });
    await drain(s);
    const run = (args) => new Promise((resolve) => execFile(process.execPath, [require('path').join(__dirname, '..', 'src', 'cli.js'), ...args], { env: { PATH: process.env.PATH, DATABASE_URL: DB, OBS_DB_SSLMODE: 'disable', OBS_ENCRYPTION_KEYS: ENC, OBS_LOG_LEVEL: 'error' } }, (err, stdout, stderr) => resolve({ code: err ? err.code : 0, stdout, stderr })));
    const st = await run(['lake-status']); assert.equal(st.code, 0, st.stderr); const j = JSON.parse(st.stdout); assert.equal(j.encryption, 'on'); assert.ok(j.files > 0);
    const v = await run(['verify-lake']); assert.equal(v.code, 0, v.stderr + v.stdout); assert.equal(JSON.parse(v.stdout).ok, true); assert.ok(JSON.parse(v.stdout).encryptedFiles > 0);
    assert.ok(!(st.stdout + st.stderr + v.stdout + v.stderr).includes(SECRET));
  } finally { await s.stop(); await fake.close(); }
});
