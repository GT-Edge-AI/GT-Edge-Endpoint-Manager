'use strict';
// 0.6.7 (Tom, Dec 8 12:49 AM): Postgres connector: off until enabled, read-only roles on curated reporting views only,
// connection string shown once, rotate and revoke, audited, never the password.
const test = require('node:test');
const assert = require('node:assert/strict');
const pg = require('pg');
const { boot, sample, TEST_DB } = require('./helpers');
const { scramVerifier } = require('../src/pgconnector');

let s;
test.before(async () => { s = await boot({ OBS_PG_CONNECTOR_HOST: 'em.example.com', OBS_PG_CONNECTOR_PORT: '6432' }); });
test.after(async () => { try { for (const r of await s.sql("SELECT rolname FROM pg_roles WHERE rolname LIKE 'gtem_ro_t%'")) { await s.sql(`DROP OWNED BY "${r.rolname}"`); await s.sql(`DROP ROLE "${r.rolname}"`); } } finally { await s.stop(); } });
async function asRole(role, fn) { const u = new URL(TEST_DB); u.username = role; u.password = ''; const c = new pg.Client({ connectionString: u.toString() }); await c.connect(); try { return await fn(c); } finally { await c.end(); } }

test('SCRAM verifier matches the PostgreSQL format and the RFC 7677 test vector', () => {
  const v = scramVerifier('pencil', { salt: Buffer.from('W22ZaJ0SNY7soEsUEjb6gQ==', 'base64') });
  assert.equal(v, 'SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=');
});

test('off by default; enable; create a role: connection string shown once; SELECT on reporting views only, read-only; audited', async () => {
  const key = (await s.admin('POST', '/api/keys', { name: 'pg' })).body.key; assert.equal((await s.api('POST', '/v1/ingest', sample('d-pg'), { authorization: 'Bearer ' + key })).status, 200);
  let v = (await s.admin('GET', '/api/pg-connector')).body; assert.equal(v.enabled, false); assert.deepEqual(v.roles, []); assert.equal(v.canManageRoles, true);
  assert.equal((await s.admin('POST', '/api/pg-connector/roles', { name: 'tbi' })).status, 409, 'needs the connector on');
  assert.equal((await s.api('GET', '/api/pg-connector')).status, 401);
  v = (await s.admin('PUT', '/api/pg-connector', { enabled: true })).body; assert.equal(v.enabled, true);
  assert.equal((await s.admin('POST', '/api/pg-connector/roles', { name: 'Bad Name!' })).status, 400);
  const r = await s.admin('POST', '/api/pg-connector/roles', { name: 'tbi', label: 'Power BI' }); assert.equal(r.status, 201, r.text);
  assert.equal(r.headers.get('cache-control'), 'no-store'); assert.equal(r.body.role, 'gtem_ro_tbi');
  assert.match(r.body.connectionString, /^postgresql:\/\/gtem_ro_tbi:[A-Za-z0-9_-]{32}@em\.example\.com:6432\/obs_test\?sslmode=verify-full$/);
  const stored = (await s.sql("SELECT rolpassword FROM pg_authid WHERE rolname = 'gtem_ro_tbi'"))[0].rolpassword;
  const m = stored.match(/^SCRAM-SHA-256\$4096:([^$]+)\$/); assert.ok(m); assert.equal(scramVerifier(r.body.password, { salt: Buffer.from(m[1], 'base64') }), stored, 'the database holds only a verifier for the password shown');
  await asRole('gtem_ro_tbi', async (c) => {
    assert.equal((await c.query('SELECT count(*)::int AS n FROM conversations')).rows[0].n, 2, 'search_path = reporting');
    assert.ok((await c.query('SELECT * FROM reporting.hosts')).rows.some((h) => h.device_id === 'd-pg'));
    for (const t of ['public.records', 'public.api_keys', 'public.users', 'public.sessions', 'public.settings', 'public.forward_destinations']) await assert.rejects(c.query(`SELECT * FROM ${t} LIMIT 1`), /permission denied|does not exist/, t);
    await assert.rejects(c.query('CREATE TABLE reporting.x (a int)'), /read-only|permission denied/);
    const cols = (await c.query('SELECT * FROM reporting.records LIMIT 1')).fields.map((f) => f.name); assert.ok(!cols.includes('data') && !cols.includes('message'), 'encrypted payloads are not in the views');
  });
  const audit = JSON.stringify((await s.store.search({ type: 'admin', limit: 200 })).records); assert.match(audit, /Created Postgres connector role gtem_ro_tbi/); assert.ok(!audit.includes(r.body.password));
  v = (await s.admin('GET', '/api/pg-connector')).body; assert.equal(v.roles[0].role_name, 'gtem_ro_tbi'); assert.ok(!JSON.stringify(v).includes(r.body.password), 'never shown again');
  assert.equal((await s.admin('POST', '/api/pg-connector/roles', { name: 'tbi' })).status, 409, 'unique');
});

test('rotate gives a new password; disable locks every role; revoke removes it from the database', async () => {
  const pw = async () => (await s.sql("SELECT rolpassword FROM pg_authid WHERE rolname = 'gtem_ro_tbi'"))[0].rolpassword;
  const before = await pw(); const r = await s.admin('POST', '/api/pg-connector/roles/gtem_ro_tbi/rotate'); assert.equal(r.status, 200, r.text); assert.notEqual(before, await pw());
  await s.admin('PUT', '/api/pg-connector', { enabled: false });
  assert.equal((await s.sql("SELECT rolcanlogin FROM pg_roles WHERE rolname = 'gtem_ro_tbi'"))[0].rolcanlogin, false);
  await assert.rejects(asRole('gtem_ro_tbi', async () => {}), /not permitted to log in/);
  await s.admin('PUT', '/api/pg-connector', { enabled: true });
  assert.equal((await s.sql("SELECT rolcanlogin FROM pg_roles WHERE rolname = 'gtem_ro_tbi'"))[0].rolcanlogin, true);
  assert.equal((await s.admin('POST', '/api/pg-connector/roles/gtem_ro_tbi/revoke')).status, 200);
  assert.equal((await s.sql("SELECT count(*)::int AS n FROM pg_roles WHERE rolname = 'gtem_ro_tbi'"))[0].n, 0);
  assert.equal((await s.admin('POST', '/api/pg-connector/roles/gtem_ro_tbi/rotate')).status, 404);
  const audit = JSON.stringify((await s.store.search({ type: 'admin', limit: 200 })).records);
  for (const x of ['Rotated the password of Postgres connector role', 'Turned off the Postgres connector', 'Revoked Postgres connector role']) assert.ok(audit.includes(x), x);
});

test('installer --postgres-connector: pg_hba (TLS, SCRAM, allow list, server user on the container network only), certificate SAN, compose file, off again', () => {
  const fs = require('fs'); const os = require('os'); const path = require('path'); const { spawnSync, execFileSync } = require('child_process');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gtem-pgc-')); for (const x of ['secrets', 'certs/db']) fs.mkdirSync(path.join(dir, x), { recursive: true });
  const o = (...a) => execFileSync('openssl', a, { cwd: dir, stdio: 'pipe' });
  o('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=t CA', '-keyout', 'secrets/db-ca.key', '-out', 'certs/db/ca.crt');
  o('req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=db', '-keyout', 'certs/db/server.key', '-out', 'srv.csr');
  fs.writeFileSync(path.join(dir, 'ext.cnf'), 'subjectAltName=DNS:db\n'); o('x509', '-req', '-in', 'srv.csr', '-CA', 'certs/db/ca.crt', '-CAkey', 'secrets/db-ca.key', '-CAcreateserial', '-days', '2', '-extfile', 'ext.cnf', '-out', 'certs/db/server.crt');
  fs.writeFileSync(path.join(dir, '.env'), 'OBS_PUBLIC_URL=https://em.example.com\n');
  const sh = (args, env) => spawnSync('bash', ['-c', `source ./install-gt-edge-endpoint-manager.sh; UNATTENDED=true; INSTALL_DIR='${dir}'; MODE=ip; PORT=8088; PROFILE=(); dc() { echo "dc $*" >> '${dir}/dc.log'; }; ACTION_ARGS=(${args}); pg_connector_cli`], { cwd: path.join(__dirname, '..'), env: { ...process.env, ...env }, encoding: 'utf8' });
  let r = sh('', { OBS_PG_CONNECTOR_PORT: '6432', OBS_PG_CONNECTOR_HOST: '10.32.1.22', OBS_PG_CONNECTOR_ALLOW: '10.0.0.0/8, 203.0.113.7/32' }); assert.equal(r.status, 0, r.stdout + r.stderr);
  const hba = fs.readFileSync(path.join(dir, 'pgconnector/pg_hba.conf'), 'utf8');
  assert.match(hba, /^hostssl obs \+gtem_reporting 10\.0\.0\.0\/8 scram-sha-256$/m); assert.match(hba, /^hostssl obs \+gtem_reporting 203\.0\.113\.7\/32 scram-sha-256$/m);
  assert.match(hba, /^hostssl obs   obs   samenet       scram-sha-256$/m); assert.match(hba, /reject$/m); assert.ok(!/0\.0\.0\.0\/0 scram/.test(hba), 'no open rule with an allow list'); assert.ok(!/^host\s+\S+\s+\S+\s+(?!127)\S+\s+(scram|md5|trust)/m.test(hba.replace(/^local.*$/m, '')), 'no plain (non-TLS) network rule except loopback');
  const env = fs.readFileSync(path.join(dir, '.env'), 'utf8'); assert.match(env, /^COMPOSE_FILE=docker-compose\.yml:docker-compose\.pgconnector\.yml$/m); assert.match(env, /^OBS_PG_CONNECTOR_PORT=6432$/m); assert.match(env, /^OBS_PG_CONNECTOR_ALLOW=10\.0\.0\.0\/8,203\.0\.113\.7\/32$/m);
  assert.match(fs.readFileSync(path.join(dir, 'docker-compose.pgconnector.yml'), 'utf8'), /OBS_PG_CONNECTOR_PORT:-5432\}:5432/);
  assert.match(execFileSync('openssl', ['x509', '-in', path.join(dir, 'certs/db/server.crt'), '-noout', '-ext', 'subjectAltName'], { encoding: 'utf8' }), /IP Address:10\.32\.1\.22/);
  assert.equal(spawnSync('openssl', ['verify', '-CAfile', path.join(dir, 'certs/db/ca.crt'), path.join(dir, 'certs/db/server.crt')]).status, 0, 'still signed by the same CA');
  assert.equal(sh('', { OBS_PG_CONNECTOR_PORT: '6432', OBS_PG_CONNECTOR_HOST: '10.32.1.22', OBS_PG_CONNECTOR_ALLOW: 'not-a-cidr' }).status !== 0, true, 'bad CIDR refused');
  r = sh('off', {}); assert.equal(r.status, 0, r.stdout + r.stderr);
  const env2 = fs.readFileSync(path.join(dir, '.env'), 'utf8'); assert.ok(!/pgconnector|OBS_PG_CONNECTOR/.test(env2), env2); assert.ok(!fs.existsSync(path.join(dir, 'pgconnector')));
  fs.rmSync(dir, { recursive: true, force: true });
});
