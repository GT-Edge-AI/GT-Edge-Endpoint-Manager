'use strict';
// 0.6.2: the health probe (Dockerfile HEALTHCHECK and the installer) must speak the scheme the server speaks. In IP / LAN mode
// that is HTTPS with a self-signed certificate; 0.6.0/0.6.1 probed plain http with wget and called a working server unhealthy.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const https = require('https');
const { spawnSync, spawn } = require('child_process');

const root = path.join(__dirname, '..');
const hasOpenssl = spawnSync('openssl', ['version']).status === 0;
function selfSigned() {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'obs-hc-'));
  const r = spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=10.0.0.1', '-keyout', path.join(d, 'k.pem'), '-out', path.join(d, 'c.pem')]);
  assert.equal(r.status, 0);
  return { cert: fs.readFileSync(path.join(d, 'c.pem')), key: fs.readFileSync(path.join(d, 'k.pem')), dir: d };
}
const handler = (status, body) => (req, res) => { if (req.url === '/healthz') { res.statusCode = status; res.end(JSON.stringify(body)); } else { res.statusCode = 404; res.end('{}'); } };
const listen = (srv) => new Promise((r) => srv.listen(0, '127.0.0.1', () => r(srv.address().port)));
const sh = (script, env) => new Promise((resolve) => { const p = spawn('bash', ['-c', script], { cwd: root, env: { ...process.env, ...env } }); let stdout = '', stderr = ''; p.stdout.on('data', (d) => (stdout += d)); p.stderr.on('data', (d) => (stderr += d)); p.on('close', (status) => resolve({ status, stdout, stderr })); });
const probe = (env) => new Promise((resolve) => { const p = spawn(process.execPath, ['scripts/healthcheck.js'], { cwd: root, env: { PATH: process.env.PATH, ...env } }); let o = '', e = ''; p.stdout.on('data', (d) => (o += d)); p.stderr.on('data', (d) => (e += d)); p.on('close', (code) => resolve({ code, o, e })); });

test('healthcheck.js: https with a self-signed certificate when OBS_TLS_CERT is set', { skip: !hasOpenssl && 'openssl not installed' }, async () => {
  const c = selfSigned(); const srv = https.createServer({ cert: c.cert, key: c.key, minVersion: 'TLSv1.3' }, handler(200, { ok: true, db: 'up' }));
  const port = await listen(srv);
  const good = await probe({ OBS_PORT: String(port), OBS_TLS_CERT: '/https/server.crt' });
  assert.equal(good.code, 0, good.e); assert.match(good.o, /"ok":true/);
  const wrong = await probe({ OBS_PORT: String(port) });   // plain http against the https server fails, as the old probe did
  assert.equal(wrong.code, 1);
  srv.close();
});

test('healthcheck.js: plain http without OBS_TLS_CERT (Cloudflare mode); unhealthy and unreachable report why', async () => {
  const srv = http.createServer(handler(200, { ok: true })); const port = await listen(srv);
  assert.equal((await probe({ OBS_PORT: String(port) })).code, 0); srv.close();
  const bad = http.createServer(handler(503, { ok: false, db: 'down' })); const p2 = await listen(bad);
  const r = await probe({ OBS_PORT: String(p2) }); assert.equal(r.code, 1); assert.match(r.e, /HTTP 503/); bad.close();
  const gone = await probe({ OBS_PORT: '9' }); assert.equal(gone.code, 1); assert.match(gone.e, /could not reach http:\/\/127\.0\.0\.1:9\/healthz/);
});

test('installer wait_healthy: succeeds against an https server, and prints the real error when it never answers', { skip: !hasOpenssl && 'openssl not installed' }, async () => {
  const c = selfSigned(); const srv = https.createServer({ cert: c.cert, key: c.key }, handler(200, { ok: true, db: 'up' })); const port = await listen(srv);
  // stub docker: "exec ... node scripts/healthcheck.js" runs the probe locally; "ps" and "logs" print fixed text
  const stub = `docker() { shift; while [[ "$1" == --profile ]]; do shift 2; done; case "$1" in exec) node scripts/healthcheck.js ;; ps) if [[ "$*" == *-q* ]]; then echo abc; else echo "app running"; fi ;; logs) echo "app log line" ;; esac; }`;
  const ok = await sh(`source ./install-gt-edge-endpoint-manager.sh; ${stub}; MODE=ip; INSTALL_DIR=/nonexistent; wait_healthy; echo DONE`, { OBS_PORT: String(port), OBS_TLS_CERT: '/x' });
  assert.equal(ok.status, 0, ok.stdout + ok.stderr); assert.match(ok.stdout, /Server is healthy/); srv.close();
  const fast = `sleep() { :; }; seq() { command seq 1 2; }`;
  const bad = await sh(`source ./install-gt-edge-endpoint-manager.sh; ${stub}; ${fast}; MODE=ip; INSTALL_DIR=/nonexistent; OBS_PUBLISHED_PORT=9; wait_healthy`, { OBS_PORT: '9', OBS_TLS_CERT: '/x' });
  assert.notEqual(bad.status, 0); assert.match(bad.stdout + bad.stderr, /could not reach https:\/\/127\.0\.0\.1:9\/healthz/); assert.match(bad.stdout, /app log line/); assert.match(bad.stdout + bad.stderr, /curl -k https:\/\/127\.0\.0\.1:9\/healthz/);
});

test('Dockerfile HEALTHCHECK uses scripts/healthcheck.js (not a hard-coded http URL)', () => {
  const d = fs.readFileSync(path.join(root, 'Dockerfile'), 'utf8');
  assert.match(d, /HEALTHCHECK[^\n]*scripts\/healthcheck\.js/); assert.doesNotMatch(d, /HEALTHCHECK[^\n]*http:\/\//);
});
