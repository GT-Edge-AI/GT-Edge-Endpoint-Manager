'use strict';
// Exercises install.sh's Cloudflare steps against a fake Cloudflare API (no real account needed).
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync, spawn } = require('child_process');
const run = (cmd, args, opts) => new Promise((resolve) => { const p = spawn(cmd, args, opts); let stdout = '', stderr = ''; p.stdout.on('data', (d) => (stdout += d)); p.stderr.on('data', (d) => (stderr += d)); p.on('close', (status) => resolve({ status, stdout, stderr })); });

const hasJq = spawnSync('jq', ['--version']).status === 0;
test('install.sh: Cloudflare tunnel, DNS and TLS 1.3 setup', { skip: !hasJq && 'jq not installed' }, async () => {
  const TOKEN = 'cf-test-token-' + Math.random().toString(36).slice(2);
  const calls = [];
  const srv = http.createServer((req, res) => {
    let body = ''; req.on('data', (c) => (body += c)); req.on('end', () => {
      calls.push({ m: req.method, u: req.url, auth: req.headers.authorization, body: body ? JSON.parse(body) : null });
      const ok = (result) => res.end(JSON.stringify({ success: true, errors: [], result }));
      if (req.headers.authorization !== 'Bearer ' + TOKEN) { res.statusCode = 403; return res.end(JSON.stringify({ success: false, errors: [{ code: 9109, message: 'Invalid access token' }] })); }
      const u = new URL(req.url, 'http://x');
      if (u.pathname === '/user/tokens/verify') return ok({ status: 'active' });
      if (u.pathname === '/accounts') return ok([{ id: 'acc1', name: 'Example Org' }]);
      if (u.pathname === '/zones') return ok(u.searchParams.get('name') === 'example.com' ? [{ id: 'zone1', name: 'example.com' }] : []);
      if (u.pathname === '/accounts/acc1/cfd_tunnel' && req.method === 'GET') return ok([]);
      if (u.pathname === '/accounts/acc1/cfd_tunnel' && req.method === 'POST') return ok({ id: 'tun1' });
      if (u.pathname === '/accounts/acc1/cfd_tunnel/tun1/configurations') return ok({});
      if (u.pathname === '/zones/zone1/dns_records' && req.method === 'GET') return ok([]);
      if (u.pathname === '/zones/zone1/dns_records' && req.method === 'POST') return ok({ id: 'rec1' });
      if (u.pathname.startsWith('/zones/zone1/hostnames/settings/min_tls_version/')) { return res.end(JSON.stringify({ success: false, errors: [{ code: 1000, message: 'not entitled' }] })); }
      if (u.pathname.startsWith('/zones/zone1/settings/')) return ok({});
      if (u.pathname === '/accounts/acc1/cfd_tunnel/tun1/token') return ok('tunnel-run-token-xyz');
      res.statusCode = 404; res.end(JSON.stringify({ success: false, errors: [{ code: 404, message: 'nope ' + u.pathname }] }));
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'obs-inst-')); fs.mkdirSync(path.join(dir, 'secrets'));
  const script = `source ./install.sh; UNATTENDED=true; INSTALL_DIR='${dir}'; setup_cloudflare; echo "URL=$PUBLIC_URL TRUST=$TRUST_PROXY BIND=$BIND TOKENVAR=\${CF_API_TOKEN:-unset}"`;
  const r = await run('bash', ['-c', script], { cwd: path.join(__dirname, '..'), env: { ...process.env, CF_API: `http://127.0.0.1:${srv.address().port}`, CF_API_TOKEN: TOKEN, OBS_HOSTNAME: 'obs.eu.example.com', CF_ZONE_WIDE_TLS13: 'yes' } });
  srv.close();
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /URL=https:\/\/obs\.eu\.example\.com TRUST=true BIND=127\.0\.0\.1 TOKENVAR=unset/);
  assert.ok(!(r.stdout + r.stderr).includes(TOKEN), 'API token must never be printed');
  const tunnelEnv = fs.readFileSync(path.join(dir, 'secrets', 'tunnel.env'), 'utf8');
  assert.equal(tunnelEnv, 'TUNNEL_TOKEN=tunnel-run-token-xyz\n');
  assert.equal(fs.statSync(path.join(dir, 'secrets', 'tunnel.env')).mode & 0o777, 0o600);
  assert.ok(!spawnSync('grep', ['-r', TOKEN, dir]).stdout.length, 'API token must not be written to disk');
  const cfg = calls.find((c) => c.u.endsWith('/configurations'));
  assert.equal(cfg.body.config.ingress[0].hostname, 'obs.eu.example.com'); assert.equal(cfg.body.config.ingress[0].service, 'http://app:8088');
  const dns = calls.find((c) => c.m === 'POST' && c.u.includes('dns_records'));
  assert.deepEqual([dns.body.type, dns.body.content, dns.body.proxied], ['CNAME', 'tun1.cfargotunnel.com', true]);
  assert.ok(calls.find((c) => c.u.includes('/hostnames/settings/min_tls_version/obs.eu.example.com')), 'tries per-hostname TLS 1.3 first');
  const zoneTls = calls.find((c) => c.u === '/zones/zone1/settings/min_tls_version');
  assert.equal(zoneTls.body.value, '1.3');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('install.sh: Backblaze B2 backup setup writes settings and keeps credentials in secret files only', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'obs-inst-b2-')); fs.mkdirSync(path.join(dir, 'secrets'));
  const script = `source ./install.sh; UNATTENDED=true; INSTALL_DIR='${dir}'; setup_backup; printf '%s\\n' "${'$'}{BACKUP_ENV[@]}"`;
  const r = await run('bash', ['-c', script], { cwd: path.join(__dirname, '..'), env: { ...process.env, OBS_BACKUP_PROVIDER: 'b2', OBS_BACKUP_BUCKET: 'audit-bk', OBS_BACKUP_REGION: 'us-west-004', OBS_BACKUP_KEY_ID: '004keyidXYZ', OBS_BACKUP_APP_KEY: 'K004-application-key-secret' } });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  for (const line of ['OBS_BACKUP_ENABLED=true', 'OBS_BACKUP_PROVIDER=b2', 'OBS_BACKUP_S3_BUCKET=audit-bk', 'OBS_BACKUP_S3_REGION=us-west-004', 'OBS_BACKUP_SCHEDULE=15 3 * * *']) assert.ok(r.stdout.includes(line), line);
  assert.ok(!(r.stdout + r.stderr).includes('K004-application-key-secret') && !r.stdout.includes('004keyidXYZ'), 'credentials are never printed or put in .env');
  assert.equal(fs.readFileSync(path.join(dir, 'secrets', 'backup_s3_secret_access_key'), 'utf8'), 'K004-application-key-secret');
  assert.equal(fs.readFileSync(path.join(dir, 'secrets', 'backup_s3_access_key_id'), 'utf8'), '004keyidXYZ');
  const bad = await run('bash', ['-c', `source ./install.sh; UNATTENDED=true; INSTALL_DIR='${dir}'; setup_backup`], { cwd: path.join(__dirname, '..'), env: { ...process.env, OBS_BACKUP_PROVIDER: 'ftp' } });
  assert.notEqual(bad.status, 0);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('install.sh passes shellcheck', { skip: spawnSync('shellcheck', ['--version']).status !== 0 && 'shellcheck not installed' }, () => {
  const r = spawnSync('shellcheck', ['-S', 'warning', path.join(__dirname, '..', 'install.sh')], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stdout);
});

test('install.sh: GT Log Server names for new installations, former names kept for existing ones', async () => {
  const names = async (dir, pre = '') => (await run('bash', ['-c', `source ./install.sh; ${pre} INSTALL_DIR='${dir}'; resolve_names >/dev/null; echo "$INSTALL_DIR|$STACK_NAME"`], { cwd: path.join(__dirname, '..') })).stdout.trim();
  const fresh = fs.mkdtempSync(path.join(os.tmpdir(), 'gtlog-new-'));
  const legacy = fs.mkdtempSync(path.join(os.tmpdir(), 'gtlog-old-')); fs.writeFileSync(path.join(legacy, '.env'), 'OBS_PUBLIC_URL=https://x\n');
  const saved = fs.mkdtempSync(path.join(os.tmpdir(), 'gtlog-saved-')); fs.writeFileSync(path.join(saved, '.env'), 'COMPOSE_PROJECT_NAME=gt-log\nOBS_BIND=0.0.0.0\n');
  if (!fs.existsSync('/var/lib/gt-obs/pgdata.img')) assert.equal(await names(fresh), `${fresh}|gt-log`, 'new installation');
  assert.equal(await names(legacy), `${legacy}|gt-obs`, 'installation from before the rename keeps its volume and tunnel names');
  assert.equal(await names(saved), `${saved}|gt-log`, 'the saved project name wins');
  const src = fs.readFileSync(path.join(__dirname, '..', 'install.sh'), 'utf8');
  assert.match(src, /gt-log\.service/); assert.match(src, /systemctl disable gt-obs\.service/); assert.match(src, /echo "COMPOSE_PROJECT_NAME=\$STACK_NAME"/);
  const compose = fs.readFileSync(path.join(__dirname, '..', 'docker-compose.yml'), 'utf8');
  assert.match(compose, /^name: gt-obs$/m, 'compose default stays gt-obs so existing volumes keep attaching'); assert.match(compose, /image: gt-log-server:local/);
  for (const d of [fresh, legacy, saved]) fs.rmSync(d, { recursive: true, force: true });
});
