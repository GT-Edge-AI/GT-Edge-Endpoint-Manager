'use strict';
// In-flight encryption to PostgreSQL. Runs when TEST_DB_SSL_CA points at the CA of a TLS-enabled test Postgres
// (see README "Tests"); skipped otherwise.
const test = require('node:test');
const assert = require('node:assert/strict');
const { boot } = require('./helpers');

const CA = process.env.TEST_DB_SSL_CA;
test('server talks to Postgres over TLS 1.3 with verify-full', { skip: !CA && 'TEST_DB_SSL_CA not set' }, async () => {
  const url = (process.env.TEST_DATABASE_URL || 'postgres://obs@127.0.0.1:55432/obs_test').replace('127.0.0.1', 'localhost');
  const s = await boot({ DATABASE_URL: url, OBS_DB_SSLMODE: 'verify-full', OBS_DB_SSL_CA_FILE: CA });
  try {
    const rows = await s.db.all('SELECT ssl, version FROM pg_stat_ssl WHERE pid = pg_backend_pid()');
    assert.equal(rows[0].ssl, true); assert.equal(rows[0].version, 'TLSv1.3');
    assert.equal((await s.api('GET', '/healthz')).body.db, 'up');
  } finally { await s.stop(); }
});

test('verify-full refuses a server whose name does not match', { skip: !CA && 'TEST_DB_SSL_CA not set' }, async () => {
  const { start } = require('../src/server');
  const url = (process.env.TEST_DATABASE_URL || 'postgres://obs@127.0.0.1:55432/obs_test').replace('localhost', '127.0.0.1');   // cert is for 'localhost' only
  await assert.rejects(start({ DATABASE_URL: url, OBS_DB_SSLMODE: 'verify-full', OBS_DB_SSL_CA_FILE: CA, OBS_PORT: '0', OBS_ENCRYPTION_KEYS: require('./helpers').ENC }, { quiet: true }), /certificate|altnames|IP/i);
});
