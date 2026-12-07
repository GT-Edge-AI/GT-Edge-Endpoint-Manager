'use strict';
// GT Log Server entry point (formerly GT Edge Observability and Audit Server).
const http = require('http');
const https = require('https');
const fs = require('fs');
const { loadConfig } = require('./config');
const { openDb } = require('./db');
const { makeCipher } = require('./crypto');
const { createStore } = require('./store');
const { createAuth } = require('./auth');
const { makeRedactor } = require('./redact');
const { createBackups } = require('./backup');
const { createApp } = require('./app');
const { createLake } = require('./lake');
const { createVault } = require('./vault');
const { createUsers } = require('./users');
const { createRuntime } = require('./runtime');
const { createForwarding } = require('./forwarding');
const { createDesktopConfigs } = require('./desktopconfig');
const { createDeployment } = require('./deployment');

async function start(env = process.env, { quiet = false, fetchImpl } = {}) {
  const cfg = loadConfig(env);
  const levels = ['debug', 'info', 'warn', 'error'];
  const log = (lvl, msg) => { if (!quiet && levels.indexOf(lvl) >= levels.indexOf(cfg.logLevel)) console.log(`${new Date().toISOString()} ${lvl.toUpperCase()} ${msg}`); };
  const cipher = makeCipher(cfg);
  if (cfg.captureContent && cfg.redaction === 'off') log('info', 'Conversation text is stored unredacted (encrypted at rest). Set OBS_REDACTION=pii to mask personal data, or OBS_CAPTURE_CONTENT=false to keep only fingerprints.');
  if (!cipher.enabled) log('warn', 'Encryption at rest is OFF (OBS_REQUIRE_ENCRYPTION=false). Do not use this setup for real data.');
  if (cfg.dbSslMode === 'disable') log('warn', 'Database connection is not encrypted (OBS_DB_SSLMODE=disable). Use require or verify-full in production.');
  if (!cfg.adminToken && !cfg.oidc.issuer) log('warn', 'Neither OBS_ADMIN_TOKEN nor single sign-on is set: nobody can sign in to the web UI.');
  const db = await openDb(cfg);
  const redactor = makeRedactor(cfg);
  const store = createStore(db, cipher, cfg, redactor);
  const users = createUsers({ db, store });
  const auth = createAuth(db, cfg, { users, ...(fetchImpl ? { fetchImpl } : {}) });
  // settings managed in the web console (storage, streaming, single sign-on); environment variables override them
  const runtime = createRuntime({ cfg, db, cipher, store, env, ...(fetchImpl ? { fetchImpl } : {}) });
  await runtime.load();
  const desktopConfigs = createDesktopConfigs({ cfg, db, store, cipher });
  // 0.6.4: once locked, the server runs only on the host it was locked on (no reset; see docs/DEPLOYMENT_LOCK.md)
  const deployment = createDeployment({ cfg, db, store, signer: desktopConfigs.signingKey });
  try { await deployment.verifyHostOrThrow(); } catch (e) { await db.close().catch(() => {}); throw e; }
  await deployment.flushPending().catch((e) => log('error', 'pending audit: ' + e.message));
  const backups = createBackups({ cfg, db, store, log, deployment });
  const vault = createVault({ db, cipher, store });
  const lake = createLake({ cfg, db, store, vault, log });
  store.setArchive(lake);
  // forwarding of the audit trail to SIEM / log-collection tools (configured in the web console)
  const forwarding = createForwarding({ cfg, db, cipher, store, redactor, log });
  store.setForwardGuard(() => forwarding.guardSeq());
  runtime.onChange(async (what) => { if (what === 'storage' || what === 'lake') lake.reset(); if (what === 'sso') auth.reset(); });
  const handler = createApp({ cfg, db, store, auth, backups, lake, vault, users, runtime, cipher, forwarding, desktopConfigs, deployment, log });
  const server = cfg.tlsCert
    ? https.createServer({ cert: fs.readFileSync(cfg.tlsCert), key: fs.readFileSync(cfg.tlsKey), minVersion: 'TLSv1.3' }, handler)
    : http.createServer(handler);
  server.requestTimeout = 60e3; server.headersTimeout = 20e3;
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(cfg.port, cfg.host, resolve); });
  const addr = server.address();
  log('info', `${require('./product').PRODUCT} ${require('../package.json').version} listening on ${cfg.tlsCert ? 'https' : 'http'}://${cfg.host}:${addr.port} (TLS ${cfg.tlsCert ? '1.3 direct' : cfg.trustProxy ? 'terminated by trusted proxy' : 'not configured'})`);
  log('info', `Desktop apps send to: ${cfg.publicUrl}/v1/ingest`);
  const timer = setInterval(() => store.purge().then((r) => r.removed && log('info', `retention removed ${r.removed} records`)).catch((e) => log('error', 'retention: ' + e.message)), Math.max(1, cfg.purgeIntervalMinutes) * 60e3);
  timer.unref();
  backups.start();
  lake.start();
  forwarding.start();
  if (lake.configured()) log('info', `Streaming records to object storage every ${cfg.lake.flushSeconds}s: ${lake.location}${cfg.lake.encrypt !== false ? ' (encrypted by the server)' : ' (NOT encrypted: OBS_LAKE_ENCRYPTION=false)'}`);
  const stop = async () => { clearInterval(timer); backups.stop(); lake.stop(); forwarding.stop(); await new Promise((r) => server.close(r)); await db.close(); };
  return { server, port: addr.port, cfg, db, store, deployment, desktopConfigs, backups, lake, vault, users, runtime, auth, forwarding, stop };
}

if (require.main === module) {
  start().then(({ stop }) => {
    const bye = () => stop().then(() => process.exit(0), () => process.exit(1));
    process.on('SIGTERM', bye); process.on('SIGINT', bye);
  }).catch((e) => { console.error('Failed to start: ' + e.message); process.exit(1); });
}
module.exports = { start };
