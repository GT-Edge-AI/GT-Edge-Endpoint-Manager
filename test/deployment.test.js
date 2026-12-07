'use strict';
// 0.6.4 (Tom, Dec 7 1:17-1:22 PM): Deployment country lock (write-once), host binding and backup watermarks.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { boot, resetDb, sample, ADMIN, ENC, TEST_DB } = require('./helpers');
const { start } = require('../src/server');
const { startFakeS3 } = require('./fake-s3');
const { generateKey } = require('../src/crypto');
const { openConfig } = require('../src/desktopconfig');
const { verifyWatermark } = require('../src/deployment');
const R = require('../src/regions');
const geoip = require('../src/geoip');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gtls-dep-'));
const hostA = path.join(tmp, 'host-a'); const hostB = path.join(tmp, 'host-b');
fs.writeFileSync(hostA, crypto.randomUUID() + '\n'); fs.writeFileSync(hostB, crypto.randomUUID() + '\n');
const BKEY = generateKey('bk1');
const SECRET = 'S3cr3t/' + crypto.randomBytes(8).toString('hex');

test('regions mirror the Desktop data modes; countries come from ISO 3166-1 with a sourced region', () => {
  assert.deepEqual(R.MODES.map((m) => m.id), ['us', 'usmil', 'ca', 'latam', 'eu', 'mena', 'africa', 'india', 'eastasia', 'sea', 'oceania', 'other', 'private']);
  assert.equal(R.COUNTRIES.length, 249);
  for (const [cc, mode] of [['US', 'us'], ['DE', 'eu'], ['GB', 'eu'], ['NO', 'eu'], ['CA', 'ca'], ['BR', 'latam'], ['AE', 'mena'], ['NG', 'africa'], ['IN', 'india'], ['JP', 'eastasia'], ['SG', 'sea'], ['AU', 'oceania'], ['CH', 'other']]) assert.equal(R.country(cc).mode, mode, cc);
  assert.deepEqual(R.allowedModes('US').map((m) => m.id), ['us', 'usmil', 'private', 'other']);
  assert.ok(!R.allowedModes('GB').some((m) => m.id === 'usmil'), 'US Military only for the United States');
  assert.ok(R.COUNTRIES.every((c) => R.BY_ID[c.mode]));
});

test('geo-IP suggestion: offline database, private addresses, and the online lookup can be switched off', async () => {
  assert.equal(geoip.isPublic('10.32.1.22'), false); assert.equal(geoip.isPublic('81.2.69.142'), true);
  const off = await geoip.suggest({ publicUrl: 'https://10.32.1.22:8088', geoipOnline: false });
  assert.equal(off.ip, null); assert.equal(off.online, false); assert.match(off.note, /pick the country/);
  const viaTrace = await geoip.suggest({ publicUrl: 'https://10.0.0.5:8088' }, { trace: async () => ({ ip: null, loc: 'DE' }) });
  assert.equal(viaTrace.country, 'DE');
  if (fs.existsSync(geoip.DB_FILE)) {
    const s = await geoip.suggest({ publicUrl: 'https://81.2.69.142:8088', geoipOnline: false });
    assert.equal(s.country, 'GB'); assert.equal(s.countrySource, 'DB-IP Lite (offline)'); assert.equal(s.online, false);
  }
});

test('lock: confirm by typing the country, write-once in the API and the database, carried in /v1/info and the Desktop config', async () => {
  const s = await boot({ OBS_HOST_ID_FILES: hostA, OBS_GEOIP_ONLINE: 'off', OBS_PUBLIC_URL: 'https://81.2.69.142:8088' });
  try {
    const d = await s.admin('GET', '/api/deployment'); assert.equal(d.status, 200);
    assert.equal(d.body.locked, false); assert.equal(d.body.countries.length, 249); assert.equal(d.body.host.readable, true);
    assert.equal((await s.api('GET', '/v1/info')).body.deployment.locked, false);
    assert.equal((await s.admin('POST', '/api/deployment/lock', { country: 'GB', mode: 'eu', confirm: 'Great Britain' })).status, 400);
    assert.equal((await s.admin('POST', '/api/deployment/lock', { country: 'GB', mode: 'usmil', confirm: 'United Kingdom' })).status, 400);
    assert.equal((await s.admin('POST', '/api/deployment/lock', { country: 'XX', confirm: 'X' })).status, 400);
    const ok = await s.admin('POST', '/api/deployment/lock', { country: 'GB', mode: 'eu', confirm: 'united kingdom' });
    assert.equal(ok.status, 201, ok.text); assert.equal(ok.body.locked, true); assert.equal(ok.body.country, 'GB'); assert.equal(ok.body.mode, 'eu');
    assert.equal(ok.body.host.matches, true); assert.equal(ok.body.host.signed, true);
    // no way to change it
    assert.equal((await s.admin('POST', '/api/deployment/lock', { country: 'FR', mode: 'eu', confirm: 'France' })).status, 409);
    for (const m of ['PUT', 'PATCH', 'DELETE']) assert.equal((await s.admin(m, '/api/deployment', { country: 'FR' })).status, 409, m);
    await assert.rejects(s.sql("UPDATE deployment_lock SET country = 'FR'"), /write-once/);
    await assert.rejects(s.sql('DELETE FROM deployment_lock'), /write-once/);
    await assert.rejects(s.sql('TRUNCATE deployment_lock'), /write-once/);
    await assert.rejects(s.sql("INSERT INTO deployment_lock (id, country, country_name, mode, server_id, host_id, host_id_source, signer_public_key, signature, locked_by) VALUES (2,'FR','France','eu','x','" + 'a'.repeat(64) + "','x','x','x','x')"), /check/);
    assert.equal((await s.sql('SELECT country FROM deployment_lock'))[0].country, 'GB');
    // shown in /v1/info (no host ID) and carried in the Desktop config
    const info = (await s.api('GET', '/v1/info')).body.deployment;
    assert.deepEqual([info.locked, info.country, info.mode, info.hostBound], [true, 'GB', 'eu', true]); assert.ok(!('hostId' in info));
    const cf = await s.admin('POST', '/api/desktop-configs', { label: 'Lab Mac', passphrase: 'correct horse battery staple' });
    assert.equal(cf.status, 201, cf.text);
    const opened = await openConfig(cf.body.file, 'correct horse battery staple');
    assert.deepEqual([opened.payload.deployment.locked, opened.payload.deployment.country, opened.payload.deployment.mode], [true, 'GB', 'eu']);
    const audit = (await s.admin('GET', '/api/audit?limit=100')).body.records;
    assert.ok(audit.some((r) => r.kind === 'deployment.lock'));
  } finally { await s.stop(); }
  // host binding: the same database on another host refuses to start
  const env = { DATABASE_URL: TEST_DB, OBS_DB_SSLMODE: 'disable', OBS_PORT: '0', OBS_HOST: '127.0.0.1', OBS_ADMIN_TOKEN: ADMIN, OBS_ENCRYPTION_KEYS: ENC, OBS_LOG_LEVEL: 'error', OBS_GEOIP_ONLINE: 'off' };
  await assert.rejects(start({ ...env, OBS_HOST_ID_FILES: hostB }, { quiet: true }), /bound to the host it was locked on/);
  const again = await start({ ...env, OBS_HOST_ID_FILES: hostA }, { quiet: true }); await again.stop();
});

test('backups carry a signed watermark and restore only into a server locked to the same country', async () => {
  const fake = await startFakeS3();
  const bk = { OBS_BACKUP_PROVIDER: 'minio', OBS_BACKUP_S3_ENDPOINT: fake.url, OBS_BACKUP_S3_BUCKET: fake.bucket, OBS_BACKUP_S3_ACCESS_KEY_ID: fake.accessKeyId, OBS_BACKUP_S3_SECRET_ACCESS_KEY: SECRET, OBS_BACKUP_KEYS: BKEY, OBS_GEOIP_ONLINE: 'off' };
  let s = await boot({ ...bk, OBS_HOST_ID_FILES: hostA });
  let backup;
  try {
    const key = (await s.admin('POST', '/api/keys', { name: 'wm' })).body.key;
    assert.equal((await s.api('POST', '/v1/ingest', sample('wm-dev'), { authorization: 'Bearer ' + key })).status, 200);
    assert.equal((await s.admin('POST', '/api/deployment/lock', { country: 'DE', mode: 'eu', confirm: 'Germany' })).status, 201);
    const w = await s.deployment.watermark('t'); assert.equal(verifyWatermark(w), true);
    assert.equal(verifyWatermark({ ...w, country: 'US' }), false, 'a changed watermark does not verify');
    const run = await s.admin('POST', '/api/backups/run'); assert.equal(run.status, 200, run.text);
    backup = [...fake.objects.values()].find((o) => o.body.length).body;
    const a = (await s.admin('GET', '/api/audit?limit=100')).body.records.find((r) => r.kind === 'backup.run');
    assert.equal((a.data || a.payload).watermark.country, 'DE');
  } catch (e) { await fake.close(); throw e; } finally { await s.stop(); }
  // the restore target: a fresh database on another host (the restore needs an empty database, so it runs from the command line)
  const { loadConfig } = require('../src/config'); const { openDb } = require('../src/db'); const { makeCipher } = require('../src/crypto');
  const { createStore } = require('../src/store'); const { makeRedactor } = require('../src/redact'); const { restore } = require('../src/backup');
  const { createDeployment } = require('../src/deployment'); const { createDesktopConfigs } = require('../src/desktopconfig');
  const fresh = async () => {
    await resetDb();
    const cfg = loadConfig({ DATABASE_URL: TEST_DB, OBS_DB_SSLMODE: 'disable', OBS_ENCRYPTION_KEYS: ENC, OBS_BACKUP_KEYS: BKEY, OBS_HOST_ID_FILES: hostB, OBS_GEOIP_ONLINE: 'off' });
    const db = await openDb(cfg); const cipher = makeCipher(cfg); const store = createStore(db, cipher, cfg, makeRedactor(cfg));
    const deployment = createDeployment({ cfg, db, store, signer: createDesktopConfigs({ cfg, db, store, cipher }).signingKey });
    return { cfg, db, store, deployment, n: async () => (await db.get('SELECT count(*)::int AS n FROM records')).n };
  };
  const actor = { subject: 'test', method: 'cli', role: 'admin' };
  try {
    let t = await fresh();
    await assert.rejects(restore({ ...t, source: backup, actor }), /Lock this server to Germany first/);
    await assert.rejects(restore({ ...t, source: backup, actor, lockAs: { country: 'FR', confirm: 'France' } }), /only to a server located in Germany/);
    assert.equal(await t.n(), 0, 'refused attempts are parked, so the database stays empty');
    assert.ok(!(await t.deployment.get()), 'a mismatching --lock-country does not lock');
    const r = await restore({ ...t, source: backup, actor, lockAs: { country: 'DE', confirm: 'Germany' } });
    assert.equal(r.verify.ok, true, JSON.stringify(r.verify)); assert.equal(r.policy.sameHost, false);
    const lockB = await t.deployment.get(); assert.equal(lockB.country, 'DE'); assert.equal(lockB.host_id_source, hostB);
    assert.equal((await t.deployment.hostCheck()).matches, true, 'the restored server is bound to its new host');
    const kinds = (await t.db.all("SELECT kind FROM records WHERE type = 'admin' ORDER BY seq")).map((x) => x.kind);
    for (const k of ['backup.restore_refused', 'deployment.lock', 'backup.restore']) assert.ok(kinds.includes(k), k + ' in ' + kinds.join(','));
    assert.equal(kinds.filter((k) => k === 'backup.restore_refused').length, 2);
    assert.equal((await t.store.verify()).ok, true);
    await t.db.close();
    // a server already locked to another country: refused
    t = await fresh();
    await t.deployment.lock({ country: 'FR', mode: 'eu', confirm: 'France' }, actor, { park: true });
    await assert.rejects(restore({ ...t, source: backup, actor }), /only to a server located in Germany/);
    await t.db.close();
  } finally { await fake.close(); }
});
