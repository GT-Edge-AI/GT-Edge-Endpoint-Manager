'use strict';
// Exercises the installer's Cloudflare steps against a fake Cloudflare API (no real account needed).
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync, spawn } = require('child_process');
const run = (cmd, args, opts) => new Promise((resolve) => { const p = spawn(cmd, args, opts); let stdout = '', stderr = ''; p.stdout.on('data', (d) => (stdout += d)); p.stderr.on('data', (d) => (stderr += d)); p.on('close', (status) => resolve({ status, stdout, stderr })); });

const hasJq = spawnSync('jq', ['--version']).status === 0;
test('installer: Cloudflare tunnel, DNS and TLS 1.3 setup', { skip: !hasJq && 'jq not installed' }, async () => {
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
  const script = `source ./install-gt-edge-endpoint-manager.sh; UNATTENDED=true; INSTALL_DIR='${dir}'; setup_cloudflare; echo "URL=$PUBLIC_URL TRUST=$TRUST_PROXY BIND=$BIND TOKENVAR=\${CF_API_TOKEN:-unset}"`;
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

test('installer: Backblaze B2 backup setup writes settings and keeps credentials in secret files only', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'obs-inst-b2-')); fs.mkdirSync(path.join(dir, 'secrets'));
  const script = `source ./install-gt-edge-endpoint-manager.sh; UNATTENDED=true; INSTALL_DIR='${dir}'; setup_backup; printf '%s\\n' "${'$'}{BACKUP_ENV[@]}"`;
  const r = await run('bash', ['-c', script], { cwd: path.join(__dirname, '..'), env: { ...process.env, OBS_BACKUP_PROVIDER: 'b2', OBS_BACKUP_BUCKET: 'audit-bk', OBS_BACKUP_REGION: 'us-west-004', OBS_BACKUP_KEY_ID: '004keyidXYZ', OBS_BACKUP_APP_KEY: 'K004-application-key-secret' } });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  for (const line of ['OBS_BACKUP_ENABLED=true', 'OBS_BACKUP_PROVIDER=b2', 'OBS_BACKUP_S3_BUCKET=audit-bk', 'OBS_BACKUP_S3_REGION=us-west-004', 'OBS_BACKUP_SCHEDULE=15 3 * * *']) assert.ok(r.stdout.includes(line), line);
  assert.ok(!(r.stdout + r.stderr).includes('K004-application-key-secret') && !r.stdout.includes('004keyidXYZ'), 'credentials are never printed or put in .env');
  assert.equal(fs.readFileSync(path.join(dir, 'secrets', 'backup_s3_secret_access_key'), 'utf8'), 'K004-application-key-secret');
  assert.equal(fs.readFileSync(path.join(dir, 'secrets', 'backup_s3_access_key_id'), 'utf8'), '004keyidXYZ');
  const bad = await run('bash', ['-c', `source ./install-gt-edge-endpoint-manager.sh; UNATTENDED=true; INSTALL_DIR='${dir}'; setup_backup`], { cwd: path.join(__dirname, '..'), env: { ...process.env, OBS_BACKUP_PROVIDER: 'ftp' } });
  assert.notEqual(bad.status, 0);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('installer passes shellcheck', { skip: spawnSync('shellcheck', ['--version']).status !== 0 && 'shellcheck not installed' }, () => {
  const r = spawnSync('shellcheck', ['-S', 'warning', path.join(__dirname, '..', 'install-gt-edge-endpoint-manager.sh')], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stdout);
});

const ROOT = path.join(__dirname, '..');
const bash = (script, env = {}) => run('bash', ['-c', `source ./install-gt-edge-endpoint-manager.sh; ${script}`], { cwd: ROOT, env: { ...process.env, ...env } });
const tmp = (p) => fs.mkdtempSync(path.join(os.tmpdir(), p));

test('installer 0.6.5: one set of names (GT Edge Endpoint Manager), and a GT Log Server installation is found for migration', async () => {
  const fresh = tmp('gtem-new-'); const old = tmp('gtem-oldlog-'); fs.writeFileSync(path.join(old, '.env'), 'COMPOSE_PROJECT_NAME=gt-log\n'); fs.writeFileSync(path.join(old, 'docker-compose.yml'), 'name: gt-obs\n');
  let r = await bash(`INSTALL_DIR='${fresh}'; resolve_names; echo "$INSTALL_DIR|$STACK_NAME|$SERVICE_NAME|$HOST_CMD"`);
  assert.equal(r.stdout.trim().split('\n').pop(), `${fresh}|gt-edge-em|gt-edge-endpoint-manager|/usr/local/bin/gt-edge-em`);
  r = await bash(`INSTALL_DIR='${fresh}'; MIGRATE_FROM='${old}'; resolve_names; echo "LEGACY=$LEGACY_DIR MIGRATE=$MIGRATE"`); assert.match(r.stdout, new RegExp(`LEGACY=${old} `));
  r = await bash(`resolve_names; echo "DIR=$INSTALL_DIR"`); assert.match(r.stdout, /DIR=\/opt\/gt-edge-em/);
  const src = fs.readFileSync(path.join(ROOT, 'install-gt-edge-endpoint-manager.sh'), 'utf8');
  assert.ok(!fs.existsSync(path.join(ROOT, 'install.sh')) && !fs.existsSync(path.join(ROOT, 'install-gt-edge-log-server.sh')), 'no wrapper scripts with the old names');
  assert.ok(!/gt-log\.service<<|cat > \/etc\/systemd\/system\/gt-log/.test(src), 'no gt-log unit is written');
  assert.match(src, /ProtectSystem=strict/); assert.match(src, /NoNewPrivileges=yes/); assert.match(src, /chattr -R \+i/);
  const compose = fs.readFileSync(path.join(ROOT, 'docker-compose.yml'), 'utf8');
  assert.match(compose, /^name: gt-edge-em$/m); assert.match(compose, /image: gt-edge-endpoint-manager:local/); assert.match(compose, /read_only: true/); assert.match(compose, /cap_drop: \[ALL\]/);
  assert.match(compose, /name: \$\{OBS_PG_VOLUME:-gt-edge-em_pgdata\}/, 'a migrated installation keeps its database volume through OBS_PG_VOLUME');
  r = await bash('show_help'); assert.match(r.stdout, /install-gt-edge-endpoint-manager\.sh --migrate/); assert.ok(!/set -euo/.test(r.stdout));
  for (const d of [fresh, old]) fs.rmSync(d, { recursive: true, force: true });
});

// A fake GT Log Server installation and a fake docker / systemctl record what the migration does.
function fakeLegacy() {
  const base = tmp('gtem-mig-'); const old = path.join(base, 'gt-log'); const neu = path.join(base, 'gt-edge-em'); const bin = path.join(base, 'bin'); const log = path.join(base, 'calls.log');
  for (const d of [old, path.join(old, 'secrets'), path.join(old, 'certs', 'db'), path.join(old, 'desktop-configs'), bin, path.join(base, 'systemd')]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(old, '.env'), 'OBS_PUBLIC_URL=https://10.32.1.22:8088\nOBS_TLS_CERT=/https/server.crt\nOBS_BIND=0.0.0.0\nCOMPOSE_PROJECT_NAME=gt-log\nOBS_LAKE_ENABLED=true\n');
  fs.writeFileSync(path.join(old, 'docker-compose.yml'), 'name: gt-obs\n'); fs.writeFileSync(path.join(old, 'secrets', 'obs_encryption_keys'), 'k1:AAAA'); fs.writeFileSync(path.join(old, 'certs', 'db', 'ca.crt'), 'CA');
  fs.writeFileSync(path.join(old, 'desktop-configs', 'GT-Log-Lab.gtlogcfg'), '{}'); fs.writeFileSync(path.join(base, 'systemd', 'gt-log.service'), '[Unit]\n');
  fs.writeFileSync(path.join(bin, 'docker'), `#!/bin/bash\necho "docker $*" >> '${log}'\ncase "$*" in *"volume inspect gt-log_pgdata"*) exit 0 ;; *"volume inspect"*) exit 1 ;; *"exec -T db pg_dump"*) echo "-- dump" ;; *"cli.js deployment"*) echo '{"locked":true,"country":"US","mode":"us","serverId":"srv_1","host":{"matches":true}}' ;; esac\nexit 0\n`, { mode: 0o755 });
  fs.writeFileSync(path.join(bin, 'systemctl'), `#!/bin/bash\necho "systemctl $*" >> '${log}'\n`, { mode: 0o755 });
  return { base, old, neu, bin, log };
}
const STUBS = (f, healthy) => `check_root(){ :; }; check_os(){ :; }; check_resources(){ :; }; check_cpu(){ :; }; check_machine_id(){ :; }; place_files(){ mkdir -p "$INSTALL_DIR/secrets"; echo "name: gt-edge-em" > "$INSTALL_DIR/docker-compose.yml"; }; lock_code_files(){ :; }; validate_install(){ echo VALIDATED; };
  create_systemd_service(){ echo CREATED_UNIT; }; wait_healthy(){ return ${healthy ? 0 : 1}; }; UNATTENDED=true; MIGRATE=true; OS=Linux; SYSTEMD_DIR='${f.base}/systemd'; MIGRATION_BACKUP_DIR='${f.base}/backups'; INSTALL_DIR='${f.neu}'; MIGRATE_FROM='${f.old}'; resolve_names;`;

test('installer --migrate: moves a GT Log Server installation once, keeping its database volume, settings and lock', async () => {
  const f = fakeLegacy();
  const r = await bash(`${STUBS(f, true)} migrate_legacy`, { PATH: `${f.bin}:${process.env.PATH}` });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const env = fs.readFileSync(path.join(f.neu, '.env'), 'utf8');
  assert.match(env, /^COMPOSE_PROJECT_NAME=gt-edge-em$/m); assert.match(env, /^OBS_PG_VOLUME=gt-log_pgdata$/m); assert.ok(!/COMPOSE_PROJECT_NAME=gt-log/.test(env));
  assert.match(env, /^OBS_PUBLIC_URL=https:\/\/10\.32\.1\.22:8088$/m, 'same address, so paired Desktops keep working'); assert.match(env, /^OBS_LAKE_ENABLED=true$/m); assert.match(env, /^OBS_HOST_MACHINE_ID=\/etc\/machine-id$/m);
  assert.equal(fs.readFileSync(path.join(f.neu, 'secrets', 'obs_encryption_keys'), 'utf8'), 'k1:AAAA'); assert.ok(fs.existsSync(path.join(f.neu, 'certs', 'db', 'ca.crt'))); assert.ok(fs.existsSync(path.join(f.neu, 'desktop-configs', 'GT-Log-Lab.gtlogcfg')));
  assert.ok(!fs.existsSync(f.old), 'the old folder is gone'); const kept = fs.readdirSync(f.base).find((d) => d.startsWith('gt-log.migrated-')); assert.ok(kept); assert.ok(!fs.existsSync(path.join(f.base, kept, 'secrets')), 'no secrets left behind');
  assert.ok(!fs.existsSync(path.join(f.base, 'systemd', 'gt-log.service')), 'old unit removed');
  const calls = fs.readFileSync(f.log, 'utf8');
  assert.match(calls, /systemctl disable --now gt-log\.service/); assert.match(calls, /-p gt-log .*down/); assert.ok(!/down[^\n]*-v\b|volume rm/.test(calls), 'volumes are never removed');
  assert.match(calls, /record-migration --from/); assert.match(r.stdout, /Deployment country lock and host binding kept/); assert.match(r.stdout, /CREATED_UNIT/);
  assert.ok(fs.readdirSync(path.join(f.base, 'backups')).some((n) => /^pre-migration-.*\.sql\.gz$/.test(n)), 'database dump taken first');
  fs.rmSync(f.base, { recursive: true, force: true });
});

test('installer --migrate: if the new service is not healthy, everything is put back and GT Log Server restarted', async () => {
  const f = fakeLegacy();
  const r = await bash(`${STUBS(f, false)} migrate_legacy`, { PATH: `${f.bin}:${process.env.PATH}` });
  assert.notEqual(r.status, 0); assert.match(r.stderr + r.stdout, /rolled back/);
  assert.equal(fs.readFileSync(path.join(f.old, 'secrets', 'obs_encryption_keys'), 'utf8'), 'k1:AAAA'); assert.ok(fs.existsSync(path.join(f.old, 'certs', 'db', 'ca.crt')));
  assert.ok(!fs.existsSync(path.join(f.neu, '.env'))); assert.match(fs.readFileSync(f.log, 'utf8'), /-p gt-log .*up -d/);
  assert.match(fs.readFileSync(f.log, 'utf8'), /systemctl enable --now gt-log\.service/);
  fs.rmSync(f.base, { recursive: true, force: true });
});

test('installer on macOS (stubbed Darwin): checks, hardware UUID host binding, compose override and launchd', async () => {
  const d = tmp('gtem-mac-'); const bin = path.join(d, 'bin'); fs.mkdirSync(bin);
  const stub = (n, body) => fs.writeFileSync(path.join(bin, n), `#!/bin/bash\n${body}\n`, { mode: 0o755 });
  stub('sw_vers', 'echo 14.6'); stub('uname', '[[ "$1" == -m ]] && echo "${FAKE_ARCH:-arm64}" || echo Darwin');
  stub('sysctl', 'case "$*" in *hw.memsize*) echo 17179869184 ;; *leaf7*) echo "${FAKE_LEAF7:-BMI2 AVX2 SMEP}" ;; *) echo ;; esac');
  stub('ioreg', 'echo \'    "IOPlatformUUID" = "4A1B2C3D-1111-2222-3333-444455556666"\'');
  stub('df', 'echo "Filesystem 1G-blocks Used Available"; echo "/dev/disk3 460 100 300"'); stub('fdesetup', 'echo "FileVault is On."');
  stub('chown', 'exit 0'); stub('launchctl', 'echo "launchctl $*" >> "$LOGF"'); stub('dscl', 'echo "NFSHomeDirectory: /Users/tom"');
  const env = { PATH: `${bin}:${process.env.PATH}`, SUDO_USER: 'tom', LOGF: path.join(d, 'calls.log') };
  const pre = `OS=Darwin; UNATTENDED=true; INSTALL_DIR='${d}/opt'; LAUNCHD_DIR='${d}'; MAC_LOG_DIR='${d}/logs'; mkdir -p "$INSTALL_DIR";`;
  let r = await bash(`${pre} check_os; check_resources; check_cpu; check_machine_id; echo "HOSTFILE=$HOST_ID_FILE NOAVX=$NO_AVX2"`, env);
  assert.equal(r.status, 0, r.stdout + r.stderr); assert.match(r.stdout, /macOS 14\.6/); assert.match(r.stdout, /Apple Silicon/); assert.match(r.stdout, /Memory: 16 GB/); assert.match(r.stdout, /Free disk: 300 GB/);
  assert.match(r.stdout, new RegExp(`HOSTFILE=${d}/opt/host/machine-id NOAVX=false`)); assert.ok(!/AVX2/.test(r.stdout), 'no AVX2 check on Apple Silicon');
  r = await bash(`${pre} check_cpu; echo "NOAVX=$NO_AVX2"`, { ...env, FAKE_ARCH: 'x86_64' }); assert.match(r.stdout, /CPU supports AVX2/);
  r = await bash(`${pre} check_cpu; echo "NOAVX=$NO_AVX2"`, { ...env, FAKE_ARCH: 'x86_64', FAKE_LEAF7: 'BMI1 SMEP' }); assert.notEqual(r.status, 0, 'Intel Mac without AVX2 stops (unattended)');
  r = await bash(`${pre} SUDO_USER=; check_os`, { ...env, SUDO_USER: '' }); assert.notEqual(r.status, 0); assert.match(r.stderr, /with sudo from your own account/);
  r = await bash(`${pre} write_mac_host_id; cat "$INSTALL_DIR/host/machine-id"`, env); assert.match(r.stdout, /4A1B2C3D-1111-2222-3333-444455556666/);
  r = await bash(`${pre} setup_encrypted_volume`, env); assert.match(r.stdout, /FileVault is on/); assert.ok(!/LUKS2,/.test(r.stdout));
  fs.writeFileSync(path.join(d, 'opt', '.env.example'), 'OBS_PUBLIC_URL=x\nOBS_TRUST_PROXY=x\n');
  r = await bash(`${pre} check_machine_id >/dev/null; MODE=ip; PUBLIC_URL=https://10.0.0.5:8088; TRUST_PROXY=false; BIND=0.0.0.0; BACKUP_ENV=(); write_env; cat "$INSTALL_DIR/.env"`, env);
  assert.equal(r.status, 0, r.stderr); assert.match(r.stdout, /^COMPOSE_FILE=docker-compose\.yml:docker-compose\.macos\.yml$/m); assert.match(r.stdout, new RegExp(`^OBS_HOST_MACHINE_ID=${d}/opt/host/machine-id$`, 'm')); assert.match(r.stdout, /^OBS_PUBLIC_URL=https:\/\/10\.0\.0\.5:8088$/m);
  r = await bash(`${pre} MODE=cloudflare; HOME_U=/Users/tom; create_launchd_service`, env); assert.equal(r.status, 0, r.stderr);
  const plist = fs.readFileSync(path.join(d, 'ai.gtedge.endpoint-manager.plist'), 'utf8');
  assert.match(plist, /<key>UserName<\/key><string>tom<\/string>/); assert.match(plist, /deploy\/macos-start\.sh<\/string><string>cloudflare/); assert.match(plist, /RunAtLoad/);
  assert.match(fs.readFileSync(env.LOGF, 'utf8'), /launchctl bootstrap system/);
  const mac = fs.readFileSync(path.join(ROOT, 'docker-compose.macos.yml'), 'utf8'); assert.match(mac, /install -o postgres -g postgres -m 600 \/certs\/server\.key \/tmp\/server\.key/);
  fs.rmSync(d, { recursive: true, force: true });
});
