'use strict';
// 0.6.2: `install-gt-edge-endpoint-manager.sh --validate`, the super admin created by the installer, and the users CLI, against a real server (TLS 1.3,
// self-signed) and database. "docker" is replaced by a shell function that runs the same commands locally.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn, spawnSync } = require('child_process');
const https = require('https');
const h = require('./helpers');
const post = (port, p, body) => new Promise((resolve, reject) => { const d = JSON.stringify(body); const q = https.request({ host: '127.0.0.1', port, path: p, method: 'POST', rejectUnauthorized: false, headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(d) } }, (r) => { let t = ''; r.on('data', (c) => (t += c)); r.on('end', () => resolve({ status: r.statusCode, text: t, body: (() => { try { return JSON.parse(t); } catch (_) { return null; } })() })); }); q.on('error', reject); q.end(d); });

const root = path.join(__dirname, '..');
const hasOpenssl = spawnSync('openssl', ['version']).status === 0;
const sh = (script, env) => new Promise((resolve) => { const p = spawn('bash', ['-c', script], { cwd: root, env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'], detached: true }); let stdout = '', stderr = ''; p.stdout.on('data', (d) => (stdout += d)); p.stderr.on('data', (d) => (stderr += d)); p.on('close', (status) => resolve({ status, stdout: stdout.replace(/\x1b\[[0-9;]*m/g, ''), stderr: stderr.replace(/\x1b\[[0-9;]*m/g, '') })); });
const STUB = `docker() { shift; while [[ "$1" == --profile ]]; do shift 2; done; case "$1" in ps) echo abc ;; exec) shift; [[ "$1" == -T ]] && shift; local svc="$1"; shift; if [[ "$svc" == db ]]; then echo "127.0.0.1:5432 - accepting connections"; else ( cd "$ROOT" && "$@" ); fi ;; esac; }`;

test('installer: super admin creation, --validate, --reset-admin and --add-user', { skip: (!hasOpenssl && 'openssl not installed') }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'obs-val-'));
  for (const d of ['certs/https', 'certs/db', 'secrets']) fs.mkdirSync(path.join(dir, d), { recursive: true });
  const r = spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '400', '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', path.join(dir, 'certs/https/server.key'), '-out', path.join(dir, 'certs/https/server.crt')]); assert.equal(r.status, 0);
  for (const f of ['certs/db/server.crt', 'certs/db/ca.crt', 'secrets/pg_password', 'secrets/obs_admin_token', 'secrets/obs_encryption_keys', 'secrets/backup_keys']) fs.writeFileSync(path.join(dir, f), 'x');
  fs.writeFileSync(path.join(dir, 'docker-compose.yml'), 'name: t\n');
  const s = await h.boot({ OBS_TLS_CERT: path.join(dir, 'certs/https/server.crt'), OBS_TLS_KEY: path.join(dir, 'certs/https/server.key') });
  try {
    const url = `https://127.0.0.1:${s.port}`;
    fs.writeFileSync(path.join(dir, '.env'), `OBS_PUBLIC_URL=${url}\nOBS_TLS_CERT=/https/server.crt\nOBS_TLS_KEY=/https/server.key\nOBS_PUBLISHED_PORT=${s.port}\n`);
    const env = { ROOT: root, OBS_PORT: String(s.port), OBS_TLS_CERT: path.join(dir, 'certs/https/server.crt'), OBS_TLS_KEY: path.join(dir, 'certs/https/server.key'), OBS_PUBLIC_URL: url, DATABASE_URL: h.TEST_DB, OBS_DB_SSLMODE: 'disable', OBS_ADMIN_TOKEN: h.ADMIN, OBS_ENCRYPTION_KEYS: h.ENC, OBS_ADMIN_EMAIL: 'tom@gtedge.ai' };
    const pre = `source ./install-gt-edge-endpoint-manager.sh; ${STUB}; UNATTENDED=true; INSTALL_DIR='${dir}'; STACK_NAME=gt-edge-em; load_install;`;
    // 1. create the super admin: password is NOT in stdout/stderr, it is in the root-only file (no terminal here)
    const a = await sh(`${pre} ADMIN_SHOWN=false; setup_admin; echo DONE`, env);
    assert.equal(a.status, 0, a.stdout + a.stderr);
    const pwFile = path.join(dir, 'secrets/first-admin-password.txt');
    const pw = fs.readFileSync(pwFile, 'utf8').trim(); assert.ok(pw.length >= 24); assert.equal(fs.statSync(pwFile).mode & 0o777, 0o600);
    assert.ok(!(a.stdout + a.stderr).includes(pw), 'password must not be printed to stdout/stderr when there is no terminal');
    assert.match(a.stdout, /Super admin ready: tom@gtedge\.ai/);
    // the account really works: sign in with the password, must change it, role admin, hash only in the database
    const login = await post(s.port, '/auth/login', { email: 'tom@gtedge.ai', password: pw }); assert.equal(login.status, 200, login.text); assert.equal(login.body.user.mustChange, true);
    const rows = await s.sql("SELECT role, must_change, password_hash FROM users WHERE email = 'tom@gtedge.ai'");
    assert.equal(rows[0].role, 'admin'); assert.equal(rows[0].must_change, true); assert.match(rows[0].password_hash, /^scrypt\$/); assert.ok(!rows[0].password_hash.includes(pw));
    const audit = await s.sql("SELECT summary FROM records WHERE type = 'admin' ORDER BY seq DESC LIMIT 5").catch(() => []); assert.ok(!JSON.stringify(audit).includes(pw));
    // 2. running it again does not change the password
    const again = await sh(`${pre} ADMIN_SHOWN=false; setup_admin; echo DONE`, env); assert.match(again.stdout, /already exists/);
    // 3. validate: everything passes on a healthy server
    const v = await sh(`${pre} validate_install`, env);
    assert.equal(v.status, 0, v.stdout + v.stderr);
    for (const re of [/PASS  App container is running/, /PASS  Database container is running/, /Database accepts connections/, /connected to its database/, /HTTPS \(TLS 1\.3.*healthz answers ok/, /Ingest endpoint .* responds \(HTTP 401/, /Server identifies itself/, /HTTPS certificate present/, /Database TLS certificate present/, /Firewall/, /Secrets present/, /A super admin account exists/, /Audit hash chain verifies/, /All checks passed/]) assert.match(v.stdout, re);
    assert.doesNotMatch(v.stdout, /FAIL/);
    // 4. reset-admin gives a new password, shown once
    fs.rmSync(pwFile);
    const rs = await sh(`${pre} ACTION=reset-admin; setup_admin tom@gtedge.ai; echo DONE`, env); assert.equal(rs.status, 0, rs.stdout + rs.stderr);
    const pw2 = fs.readFileSync(pwFile, 'utf8').trim(); assert.notEqual(pw2, pw); assert.ok(!(rs.stdout + rs.stderr).includes(pw2));
    // 5. add a user with a role, list, disable
    const au = await sh(`${pre} ACTION_ARGS=(viewer@gtedge.ai auditor "A Viewer"); add_user_cli; ( cd "$ROOT" && node src/cli.js list-users ); ( cd "$ROOT" && node src/cli.js disable-user viewer@gtedge.ai )`, env);
    assert.equal(au.status, 0, au.stdout + au.stderr); assert.match(au.stdout, /Added viewer@gtedge\.ai as auditor/); assert.match(au.stdout, /viewer@gtedge\.ai\tauditor\tactive/); assert.match(au.stdout, /DISABLED viewer@gtedge\.ai/);
    assert.match(v.stdout, /HTTPS certificate present, valid until .*, SHA-256 ([0-9A-F]{2}:){31}[0-9A-F]{2}/);
    // 5b. Desktop config from the installer: file saved root-only, generated passphrase not in stdout (no terminal: root-only file)
    fs.rmSync(pwFile, { force: true });
    const dcfg = await sh(`${pre} ACTION_ARGS=("Lab PC" 3); desktop_config_cli`, env);
    assert.equal(dcfg.status, 0, dcfg.stdout + dcfg.stderr);
    const cfgFile = path.join(dir, 'desktop-configs', 'GT-Edge-EM-Lab-PC.gtlogcfg'); assert.equal(fs.statSync(cfgFile).mode & 0o777, 0o600);
    const pass = fs.readFileSync(pwFile, 'utf8').trim(); assert.ok(!(dcfg.stdout + dcfg.stderr).includes(pass));
    const opened = await require('../src/desktopconfig').openConfig(fs.readFileSync(cfgFile, 'utf8'), pass);
    assert.equal(opened.payload.label, 'Lab PC'); assert.match(opened.payload.server.tlsSha256, /^[0-9a-f]{64}$/);
    // typed passphrase goes through stdin
    const typed = await sh(`${pre} GTEM_CONFIG_PASSPHRASE='typed passphrase 123'; ACTION_ARGS=("Lab PC 2"); desktop_config_cli`, env);
    assert.equal(typed.status, 0, typed.stdout + typed.stderr); await require('../src/desktopconfig').openConfig(fs.readFileSync(path.join(dir, 'desktop-configs', 'GT-Edge-EM-Lab-PC-2.gtlogcfg'), 'utf8'), 'typed passphrase 123');
    // 5c. --configure-sso: host name, new certificate that keeps the IP, settings root-only, secret never printed
    const SECRET = 'GOCSPX-test-secret-' + Math.random().toString(36).slice(2);
    const sso = await sh(`${pre} chown() { :; }; PUBLIC_URL='https://10.32.1.22:8088'; configure_sso`, { ...env, OBS_SSO_HOSTNAME: 'logs.gtedge.ai', OBS_OIDC_CLIENT_ID: '123-abc.apps.googleusercontent.com', OBS_OIDC_CLIENT_SECRET: SECRET, OBS_SSO_DOMAIN: 'gtedge.ai' });
    assert.equal(sso.status, 0, sso.stdout + sso.stderr);
    assert.match(sso.stdout, /https:\/\/logs\.gtedge\.ai:8088\/auth\/oidc\/callback/); assert.ok(!(sso.stdout + sso.stderr).includes(SECRET));
    assert.equal(fs.readFileSync(path.join(dir, 'secrets/oidc_client_secret'), 'utf8'), SECRET);
    const ssoEnv = fs.readFileSync(path.join(dir, 'secrets/sso.env'), 'utf8'); assert.equal(fs.statSync(path.join(dir, 'secrets/sso.env')).mode & 0o777, 0o600);
    for (const l of ['OBS_PUBLIC_URL=https://logs.gtedge.ai:8088', 'OBS_OIDC_ISSUER=https://accounts.google.com', 'OBS_OIDC_CLIENT_ID=123-abc.apps.googleusercontent.com', 'OBS_OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc_client_secret', 'OBS_OIDC_ALLOWED_DOMAINS=gtedge.ai', 'OBS_OIDC_DOMAIN_ROLE=approval']) assert.ok(ssoEnv.includes(l), l);
    assert.ok(!ssoEnv.includes(SECRET));
    const san = new (require('crypto').X509Certificate)(fs.readFileSync(path.join(dir, 'certs/https/server.crt'))).subjectAltName; assert.match(san, /DNS:logs\.gtedge\.ai/); assert.match(san, /IP Address:10\.32\.1\.22/);
    const badHost = await sh(`${pre} configure_sso`, { ...env, OBS_SSO_HOSTNAME: '10.32.1.22' }); assert.notEqual(badHost.status, 0); assert.match(badHost.stdout + badHost.stderr, /not a host name Google accepts/);
    // 6. validate fails clearly when the server is down
    await s.stop();
    const down = await sh(`${pre} validate_install`, env); assert.equal(down.status, 1); assert.match(down.stdout, /FAIL/); assert.match(down.stdout, /check\(s\) failed/);
  } finally { await s.stop().catch(() => {}); }
});
