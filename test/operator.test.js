'use strict';
// 0.6.7.1: the endpoint-manager operator menu (deploy/endpoint-manager, installed as /usr/local/bin/endpoint-manager).
// Runs the real menu against a fake host: /opt in a temporary folder, a local git repository standing in for the GitHub
// releases, and a recording fake "docker" and "systemctl". The real installer runs behind it (sourced with the same host
// stubs as existing.test.js), so the menu and the installer are tested together. Nothing real is touched.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync, spawn } = require('child_process');

const ROOT = path.join(__dirname, '..');
const STUB = path.join(ROOT, 'deploy', 'endpoint-manager');
const w = (f, t, mode) => { fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, t, mode ? { mode } : undefined); };
const git = (cwd, ...a) => { const r = spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...a], { cwd, encoding: 'utf8' }); if (r.status !== 0) throw new Error(r.stderr); return r.stdout; };
const strip = (s) => s.replace(/\x1b\[[0-9;]*m/g, '');

// A repository with the published releases: v0.6.6.1, v0.6.7, v0.6.7.1 (this code) and v0.6.8; v0.6.9-beta is a pre-release.
let REPO; const RELEASES = ['0.6.6.1', '0.6.7', '0.6.7.1', '0.6.8'];
function makeRepo() {
  if (REPO) return REPO;
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'gtem-op-repo-')); const src = path.join(base, 'src');
  const files = git(ROOT, 'ls-files', '-z').split('\0').filter(Boolean).concat(['deploy/endpoint-manager', 'test/operator.test.js']);
  for (const f of new Set(files)) { const from = path.join(ROOT, f); if (fs.existsSync(from) && fs.statSync(from).isFile()) { fs.mkdirSync(path.dirname(path.join(src, f)), { recursive: true }); fs.copyFileSync(from, path.join(src, f)); } }
  git(src, 'init', '-q'); git(src, 'add', '-A'); git(src, 'commit', '-qm', 'base');
  for (const v of RELEASES.concat(['0.6.9'])) {
    const pj = path.join(src, 'package.json'); fs.writeFileSync(pj, fs.readFileSync(pj, 'utf8').replace(/^  "version": "[^"]*"/m, `  "version": "${v}"`));
    git(src, 'commit', '-qam', v); git(src, 'tag', v === '0.6.9' ? 'v0.6.9-beta' : `v${v}`);
  }
  const rel = RELEASES.map((v) => ({ tag_name: `v${v}`, draft: false, prerelease: false })).reverse();
  rel.unshift({ tag_name: 'v0.6.9-beta', draft: false, prerelease: true }, { tag_name: 'v0.7.0', draft: true, prerelease: false });
  w(path.join(base, 'releases.json'), JSON.stringify(rel));
  REPO = { base, src, releases: path.join(base, 'releases.json') }; return REPO;
}

function world({ installed = '0.6.7', extra = false } = {}) {
  const r = makeRepo();
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'gtem-op-')); const j = (...a) => path.join(base, ...a); const log = j('calls.log');
  for (const d of ['opt', 'bin', 'systemd', 'lib', 'etc', 'backups', 'work']) fs.mkdirSync(j(d), { recursive: true });
  const mk = (dir, stack, ver, port) => {
    w(path.join(dir, '.env'), `OBS_PUBLIC_URL=https://10.32.1.22:${port}\nOBS_TLS_CERT=/https/server.crt\nOBS_BIND=0.0.0.0\nCOMPOSE_PROJECT_NAME=${stack}\nOBS_PUBLISHED_PORT=${port}\n`);
    w(path.join(dir, 'docker-compose.yml'), `name: ${stack}\n`); w(path.join(dir, 'package.json'), `{\n  "name": "x",\n  "version": "${ver}"\n}\n`);
    fs.copyFileSync(path.join(ROOT, 'install-gt-edge-endpoint-manager.sh'), path.join(dir, 'install-gt-edge-endpoint-manager.sh'));
    w(path.join(dir, 'src', 'cli.js'), '// cli'); w(path.join(dir, 'secrets', 'obs_encryption_keys'), 'k1:AAAA'); w(path.join(dir, 'secrets', 'oidc_client_secret'), '');
  };
  if (installed) mk(j('opt', 'gt-edge-em'), 'gt-edge-em', installed, 8088);
  if (extra) mk(j('opt', 'gt-edge-em-2'), 'gt-edge-em-2', '0.6.8', 8089);
  w(j('running'), '1');
  w(j('bin', 'docker'), `#!/bin/bash
B='${base}'; echo "docker $*" >> '${log}'
case "$*" in
  *"volume inspect"*) exit 1 ;;
  *"pg_dump"*) echo "-- dump" ;;
  *"ps --status running -q"*) [[ -e "$B/running" ]] && echo abc ;;
  *"cli.js list-users"*) echo "admin@gt-edge-em.local admin active" ;;
  *"cli.js reset-password"*) echo "PASSWORD NewPassword-1234567890abcd" ;;
  *"cli.js ensure-admin"*) echo "CREATED x"; echo "PASSWORD CreatedPassword-1234567890ab" ;;
  *"cli.js add-user"*) echo "PASSWORD UserPassword-1234567890abcd" ;;
  *"cli.js enable-user"*) echo "ENABLED" ;;
  *"cli.js deployment"*) echo '{"locked":false}' ;;
esac
exit 0\n`, 0o755);
  for (const n of ['systemctl', 'cryptsetup', 'umount', 'launchctl', 'chattr']) w(j('bin', n), `#!/bin/bash\necho "${n} $*" >> '${log}'\n`, 0o755);
  // the installer behind the menu: the real one, with the same host stubs as existing.test.js (no root, no real host)
  w(j('wrapper.sh'), `src="$1"; shift; echo "INSTALLER $src $*" >> '${log}'
source "$src"
check_root(){ :; }; check_os(){ :; }; check_resources(){ :; }; check_cpu(){ :; }; check_machine_id(){ :; }; lock_code_files(){ :; }; unlock_code_files(){ :; }
install_deps(){ echo DEPS; }; check_mac_file_sharing(){ :; }; setup_encrypted_volume(){ :; }; gen_db_certs(){ :; }; show_cert(){ :; }
setup_ip_mode(){ PUBLIC_URL="https://10.32.1.22:\${SIDE_PORT:-8088}"; BIND=0.0.0.0; TRUST_PROXY=false; }; setup_backup(){ BACKUP_ENV=(); }; setup_cloudflare(){ echo "no Cloudflare in tests"; exit 1; }; write_mac_host_id(){ :; }
validate_install(){ VAL_FAIL=0; VAL_PASS=17; VAL_WARN=0; echo "  PASS  17 checks (fake host)"; echo VALIDATED; }; wait_healthy(){ return 0; }
OS=Linux; SYSTEMD_DIR='${j('systemd')}'; HOST_ID_FILE=/etc/machine-id; HOST_CMD="$BIN_DIR/gt-edge-em"
main "$@"\n`);
  const env = { ...process.env, PATH: `${j('bin')}:${process.env.PATH}`, OBS_OPT_ROOT: j('opt'), OBS_LIB_ROOT: j('lib'), OBS_ETC_ROOT: j('etc'), OBS_BIN_DIR: j('bin'),
    OBS_MIGRATION_BACKUP_DIR: j('backups'), OBS_HOST_LABEL: 'emtest', EM_SKIP_ROOT_CHECK: 'yes', EM_REPO_URL: r.src, EM_RELEASES_FILE: r.releases,
    EM_WORK_DIR: j('work'), EM_INSTALLER_WRAPPER: j('wrapper.sh'), OBS_SOURCE_REPO: r.src };
  const run = (args, input = '', extra = {}) => new Promise((resolve) => {
    const p = spawn('bash', [STUB, ...args], { env: { ...env, ...extra }, stdio: ['pipe', 'pipe', 'pipe'] }); let out = '';
    p.stdout.on('data', (d) => (out += d)); p.stderr.on('data', (d) => (out += d)); p.stdin.end(input);
    p.on('close', (status) => resolve({ status, out: strip(out) }));
  });
  const calls = () => (fs.existsSync(log) ? fs.readFileSync(log, 'utf8') : '');
  return { base, j, run, calls, cleanup: () => fs.rmSync(base, { recursive: true, force: true }) };
}
const ver = (d) => (fs.readFileSync(path.join(d, 'package.json'), 'utf8').match(/"version": "([^"]+)"/) || [])[1];

test('0.6.7.1 menu: titled "What would you like to do?", the six choices in order, Quit changes nothing', async () => {
  const x = world();
  const r = await x.run([], '6\n', { EM_INTERACTIVE: 'yes' }); assert.equal(r.status, 0, r.out);
  const want = ['What would you like to do?', '1) New install', '2) Upgrade', '3) Full installation wipe (not recoverable)', '4) Validate the installation and generate a new super admin password', '5) Add a user', '6) Quit'];
  let at = -1; for (const s of want) { const i = r.out.indexOf(s); assert.ok(i > at, `"${s}" in order`); at = i; }
  assert.match(r.out, /GT Edge Endpoint Manager 0\.6\.7 in .*gt-edge-em \(running\)/);
  assert.ok(!/INSTALLER/.test(x.calls()), 'nothing run');
  const bad = await x.run([], '9\n6\n'); assert.equal(bad.status, 0); assert.match(bad.out, /type a number from 1 to 6/);
  const eof = await x.run([], ''); assert.equal(eof.status, 0, 'end of input quits');
  x.cleanup();
});

test('0.6.7.1 version order and the release list: published only, newest first, 4-part versions', async () => {
  const x = world();
  const r = await x.run(['versions']); assert.equal(r.status, 0, r.out);
  assert.match(r.out, /0\.6\.8  \(latest\)\n  0\.6\.7\.1\n  0\.6\.7\n  0\.6\.6\.1/); assert.ok(!/0\.6\.9|0\.7\.0/.test(r.out), 'no pre-release, no draft');
  x.cleanup();
});

test('0.6.7.1 Upgrade: shows the installed version and the newer releases, the admin picks one, the real installer upgrades to it', async () => {
  const x = world({ installed: '0.6.7' }); const dir = x.j('opt', 'gt-edge-em');
  const r = await x.run([], '2\n2\ny\n\n6\n', { EM_INTERACTIVE: 'yes' }); assert.equal(r.status, 0, r.out);
  assert.match(r.out, /Installed: 0\.6\.7 in /); assert.match(r.out, /1\) 0\.6\.8  \(latest\)\n\s+2\) 0\.6\.7\.1\n/); assert.ok(!/\d\) 0\.6\.6\.1/.test(r.out), 'older not offered');
  assert.match(r.out, /Upgrade: GT Edge Endpoint Manager 0\.6\.7 to 0\.6\.7\.1/); assert.match(r.out, /Upgrade finished/);
  assert.equal(ver(dir), '0.6.7.1', 'the chosen version is installed'); assert.equal(fs.readFileSync(path.join(dir, 'secrets', 'obs_encryption_keys'), 'utf8'), 'k1:AAAA', 'secrets kept');
  assert.match(x.calls(), /INSTALLER .*work\/endpoint-manager-.*\/src\/install-gt-edge-endpoint-manager\.sh --upgrade --dir /); assert.ok(!/down -v|volume rm/.test(x.calls()), 'no data removed');
  assert.ok(fs.readdirSync(x.j('backups')).some((n) => /^pre-upgrade-.*\.sql\.gz$/.test(n)), 'dump taken');
  assert.ok(fs.existsSync(x.j('bin', 'endpoint-manager')), 'the upgrade installs the endpoint-manager command'); assert.deepEqual(fs.readdirSync(x.j('work')), [], 'download removed');
  // already newest
  const n = await x.run(['upgrade'], '', { EM_INTERACTIVE: 'yes' }); assert.match(n.out, /1\) 0\.6\.8/);
  fs.writeFileSync(path.join(dir, 'package.json'), '{\n  "version": "0.6.8"\n}\n'); const z = await x.run(['upgrade']); assert.match(z.out, /You have the newest release \(0\.6\.8\)/);
  x.cleanup();
});

test('0.6.7.1 upgrade flags: --version X --yes runs unattended; older, same or unknown versions are refused', async () => {
  const x = world({ installed: '0.6.7' }); const dir = x.j('opt', 'gt-edge-em');
  let r = await x.run(['upgrade', '--version', '0.6.6.1']); assert.notEqual(r.status, 0); assert.match(r.out, /not newer than the installed 0\.6\.7/);
  r = await x.run(['upgrade', '--version', '0.6.7']); assert.notEqual(r.status, 0);
  r = await x.run(['upgrade', '--version', '0.6.9']); assert.notEqual(r.status, 0); assert.match(r.out, /not a published release/);
  assert.equal(ver(dir), '0.6.7'); assert.ok(!/INSTALLER/.test(x.calls()));
  r = await x.run(['upgrade', '--version', 'latest', '--yes']); assert.equal(r.status, 0, r.out); assert.equal(ver(dir), '0.6.8');
  assert.match(x.calls(), /--upgrade --dir \S+ --unattended/);
  x.cleanup();
});

test('0.6.7.1 Validate and a new super admin password: health checks, then the password (never logged)', async () => {
  const x = world();
  const r = await x.run([], '4\n\n6\n', { EM_INTERACTIVE: 'yes' }); assert.equal(r.status, 0, r.out);
  assert.match(r.out, /Step 1 of 2: validating/); assert.match(r.out, /VALIDATED/); assert.match(r.out, /Step 2 of 2: super admin/);
  assert.match(x.calls(), /INSTALLER \S+work\/endpoint-manager-\S+\/install-gt-edge-endpoint-manager\.sh --dir \S+gt-edge-em --validate-and-reset-admin/);
  assert.ok(!/NewPassword/.test(x.calls()), 'the password is not in the call log');
  const f = await x.run(['validate', '--email', 'tom@gtedge.ai']); assert.equal(f.status, 0, f.out); assert.match(x.calls(), /--validate-and-reset-admin tom@gtedge\.ai/);
  const c = await x.run(['check']); assert.equal(c.status, 0, c.out); assert.match(x.calls(), /--dir \S+ --validate$/m);
  x.cleanup();
});

test('0.6.7.1 Add a user: asks name, email and role, then creates it; a bad email or role changes nothing', async () => {
  const x = world();
  let r = await x.run([], '5\nDana Castro\ndana@example.com\n1\n\n6\n', { EM_INTERACTIVE: 'yes' }); assert.equal(r.status, 0, r.out);
  assert.match(r.out, /1\) admin/); assert.match(r.out, /Added dana@example\.com as admin/);
  assert.match(x.calls(), /--add-user dana@example\.com admin Dana Castro/); assert.match(x.calls(), /cli\.js add-user dana@example\.com admin Dana Castro/);
  r = await x.run([], '5\nX\nnot-an-email\n2\n\n6\n', { EM_INTERACTIVE: 'yes' }); assert.match(r.out, /Not an email address/);
  r = await x.run(['add-user', '--email', 'a@b.co', '--role', 'root']); assert.notEqual(r.status, 0); assert.match(r.out, /admin, auditor or security/);
  r = await x.run(['add-user', '--email', 'sam@example.com', '--role', 'security', '--name', 'Sam Lee']); assert.equal(r.status, 0, r.out); assert.match(x.calls(), /cli\.js add-user sam@example\.com security Sam Lee/);
  x.cleanup();
});

test('0.6.7.1 Full installation wipe: typed phrase, removes the installation, endpoint-manager stays for a new install', async () => {
  const x = world(); const dir = x.j('opt', 'gt-edge-em'); w(x.j('bin', 'endpoint-manager'), '#!/bin/bash\n', 0o755);
  let r = await x.run([], '3\nwrong phrase\n\n6\n', { EM_INTERACTIVE: 'yes', OBS_INTERACTIVE: 'yes' }); assert.match(r.out, /FULL INSTALLATION WIPE/); assert.match(r.out, /type exactly:\s+NUCLEAR WIPE emtest/);
  assert.match(r.out, /not the confirmation phrase/); assert.ok(fs.existsSync(dir), 'wrong phrase: nothing removed');
  r = await x.run([], '3\nNUCLEAR WIPE emtest\n\n6\n', { EM_INTERACTIVE: 'yes', OBS_INTERACTIVE: 'yes' }); assert.equal(r.status, 0, r.out);
  assert.ok(!fs.existsSync(dir), 'removed'); assert.match(x.calls(), /down -v/); assert.match(x.calls(), /--wipe --no-reinstall/);
  assert.ok(fs.existsSync(x.j('bin', 'endpoint-manager')), 'endpoint-manager stays'); assert.match(r.out, /No installation on this host yet/);
  x.cleanup();
  const y = world(); r = await y.run(['wipe']); assert.notEqual(r.status, 0); assert.match(r.out, /--confirm "NUCLEAR WIPE/); assert.ok(fs.existsSync(y.j('opt', 'gt-edge-em')));
  r = await y.run(['wipe', '--confirm', 'NUCLEAR WIPE emtest']); assert.equal(r.status, 0, r.out); assert.ok(!fs.existsSync(y.j('opt', 'gt-edge-em')));
  y.cleanup();
});

test('0.6.7.1 New install: on an empty host the chosen release installs and puts endpoint-manager in place; next to one it goes side by side', async () => {
  const x = world({ installed: '' });
  let r = await x.run([], "1\n2\n2\n\n6\n", { EM_INTERACTIVE: "yes" }); assert.equal(r.status, 0, r.out);
  assert.match(r.out, /1\) 0\.6\.8 \(latest\)\n\s+2\) 0\.6\.7\.1/); const dir = x.j('opt', 'gt-edge-em');
  assert.equal(ver(dir), '0.6.7.1'); assert.ok(fs.existsSync(path.join(dir, 'deploy', 'endpoint-manager')));
  assert.ok(fs.existsSync(x.j('bin', 'endpoint-manager')) && fs.existsSync(x.j('bin', 'gt-edge-em')), 'both commands installed');
  assert.match(r.out, /Operator menu: type\s+endpoint-manager/); assert.match(r.out, /GT Edge Endpoint Manager is running/);
  // with one installed: side by side after a yes, its own folder and port; the first is untouched
  r = await x.run(['install', '--version', '0.6.7.1', '--', '--mode', 'ip'], 'y\n\n', { EM_INTERACTIVE: 'yes' }); assert.equal(r.status, 0, r.out);
  assert.match(r.out, /already here/); assert.ok(fs.existsSync(x.j('opt', 'gt-edge-em-2', '.env'))); assert.equal(ver(dir), '0.6.7.1');
  assert.match(fs.readFileSync(x.j('opt', 'gt-edge-em-2', '.env'), 'utf8'), /OBS_PUBLISHED_PORT=8089/);
  r = await x.run(['install'], 'n\n', { EM_INTERACTIVE: 'yes' }); assert.match(r.out, /Nothing was changed/);
  x.cleanup();
});

test('0.6.7.1 two installations: the menu asks which one; scripts must say --dir', async () => {
  const x = world({ installed: '0.6.7', extra: true });
  let r = await x.run(['check']); assert.notEqual(r.status, 0); assert.match(r.out, /More than one installation/);
  r = await x.run(['check', '--dir', x.j('opt', 'gt-edge-em-2')]); assert.equal(r.status, 0, r.out);
  r = await x.run([], '4\n2\n\n6\n', { EM_INTERACTIVE: 'yes' }); assert.match(r.out, /Which installation\?/); assert.match(x.calls(), /--dir \S+gt-edge-em-2 --validate-and-reset-admin/);
  x.cleanup();
});

test('0.6.7.1 installer menu (curl one-liner on a host that has an installation) shows the same six choices; 5 adds a user', async () => {
  const x = world();
  const r = await new Promise((resolve) => { const p = spawn('bash', [x.j('wrapper.sh'), path.join(ROOT, 'install-gt-edge-endpoint-manager.sh')], { env: { ...process.env, PATH: `${x.j('bin')}:${process.env.PATH}`, OBS_OPT_ROOT: x.j('opt'), OBS_BIN_DIR: x.j('bin'), OBS_LIB_ROOT: x.j('lib'), OBS_ETC_ROOT: x.j('etc'), OBS_INTERACTIVE: 'yes' } }); let o = ''; p.stdout.on('data', (d) => (o += d)); p.stderr.on('data', (d) => (o += d)); p.stdin.end('5\nlee@example.com\nLee\nauditor\n'); p.on('close', (s) => resolve({ status: s, out: strip(o) })); });
  for (const s of ['1) New install', '2) Upgrade', '3) Full installation wipe (not recoverable)', '4) Validate the installation and generate a new super admin password', '5) Add a user', '6) Quit']) assert.ok(r.out.includes(s), s);
  assert.equal(r.status, 0, r.out); assert.match(x.calls(), /cli\.js add-user lee@example\.com auditor Lee/);
  x.cleanup();
});

test('0.6.7.1 over a terminal (a pseudo-terminal, as with SSH): prompts show, the password is shown on the terminal only', { skip: spawnSync('script', ['--version']).status !== 0 && 'no script(1)' }, async () => {
  const x = world();
  // run the menu inside script(1), which gives it a real terminal
  const run = (input) => new Promise((resolve) => {
    const p = spawn('script', ['-qec', `bash ${STUB}`, '/dev/null'], { env: { ...process.env, PATH: `${x.j('bin')}:${process.env.PATH}`, OBS_OPT_ROOT: x.j('opt'), OBS_LIB_ROOT: x.j('lib'), OBS_ETC_ROOT: x.j('etc'), OBS_BIN_DIR: x.j('bin'), OBS_MIGRATION_BACKUP_DIR: x.j('backups'), OBS_HOST_LABEL: 'emtest', EM_SKIP_ROOT_CHECK: 'yes', EM_REPO_URL: makeRepo().src, EM_RELEASES_FILE: makeRepo().releases, EM_WORK_DIR: x.j('work'), EM_INSTALLER_WRAPPER: x.j('wrapper.sh') }, stdio: ['pipe', 'pipe', 'pipe'] });
    let out = ''; p.stdout.on('data', (d) => (out += d)); p.stderr.on('data', (d) => (out += d)); p.stdin.end(input); p.on('close', (status) => resolve({ status, out: strip(out) }));
  });
  let r = await run('4\n\n6\n'); assert.equal(r.status, 0, r.out);
  assert.match(r.out, /Choose 1-6:/); assert.match(r.out, /NEW SUPER ADMIN|Password:\s+NewPassword-1234567890abcd/); assert.match(r.out, /NewPassword-1234567890abcd/);
  assert.ok(!fs.existsSync(path.join(x.j('opt', 'gt-edge-em'), 'secrets', 'first-admin-password.txt')), 'not saved to a file when there is a terminal');
  assert.ok(!/NewPassword/.test(x.calls()), 'not in the call log');
  r = await run('5\nDana Castro\ndana@example.com\n2\n\n6\n'); assert.match(r.out, /Full name:/); assert.match(r.out, /Email \(this is the sign-in name\):/); assert.match(r.out, /Added dana@example\.com as auditor/);
  x.cleanup();
});

test('0.6.7.2 one-line install from a release URL installs that release, not the newest code on main', async () => {
  const r = makeRepo(); const base = fs.mkdtempSync(path.join(os.tmpdir(), 'gtem-op-pin-'));
  const lone = path.join(base, 'lone'); fs.mkdirSync(lone); fs.copyFileSync(path.join(ROOT, 'install-gt-edge-endpoint-manager.sh'), path.join(lone, 'install-gt-edge-endpoint-manager.sh'));
  const run = (v, dir) => spawnSync('bash', ['-c', `source ./install-gt-edge-endpoint-manager.sh; OS=Linux; write_mac_host_id(){ :; }; INSTALLER_VERSION=${v}; SOURCE_REPO='${r.src}'; INSTALL_DIR='${dir}'; place_files; sed -n 's/^  "version": *"\\([^"]*\\)".*/\\1/p' '${dir}/package.json'`], { cwd: lone, encoding: 'utf8' });
  let o = run('0.6.7.1', path.join(base, 'a')); assert.equal(o.status, 0, o.stderr + o.stdout); assert.match(o.stdout, /Downloading server files for 0\.6\.7\.1/); assert.match(o.stdout.trim().split('\n').pop(), /^0\.6\.7\.1$/);
  o = run('0.6.8', path.join(base, 'b')); assert.match(o.stdout.trim().split('\n').pop(), /^0\.6\.8$/);
  o = run('9.9.9', path.join(base, 'c')); assert.equal(o.status, 0, o.stderr + o.stdout); assert.match(o.stdout, /v9\.9\.9 was not found/); assert.match(o.stdout.trim().split('\n').pop(), /^0\.6\.9$/, 'falls back to main');
  fs.rmSync(base, { recursive: true, force: true });
});

test('0.6.7.3 copying server files over an older install leaves no stale code file (signed list stays exact)', async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'gtem-op-stale-')); const dest = path.join(base, 'opt');
  for (const f of ['src/zz_old_release_only.js', 'migrations/999_old_release_only.sql', 'public/zz-old-release-only.png']) { fs.mkdirSync(path.join(dest, path.dirname(f)), { recursive: true }); fs.writeFileSync(path.join(dest, f), 'left over from a newer release'); }
  fs.mkdirSync(path.join(dest, 'secrets'), { recursive: true }); fs.writeFileSync(path.join(dest, 'secrets', 'pg_password'), 'keep'); fs.writeFileSync(path.join(dest, '.env'), 'KEEP=1\n');
  const o = spawnSync('bash', ['-c', `source ./install-gt-edge-endpoint-manager.sh; OS=Linux; write_mac_host_id(){ :; }; INSTALL_DIR='${dest}'; place_files`], { cwd: ROOT, encoding: 'utf8' });
  assert.equal(o.status, 0, o.stderr + o.stdout);
  for (const f of ['src/zz_old_release_only.js', 'migrations/999_old_release_only.sql', 'public/zz-old-release-only.png']) assert.ok(!fs.existsSync(path.join(dest, f)), f + ' removed');
  assert.ok(fs.existsSync(path.join(dest, 'src', 'server.js')), 'release files are in place');
  assert.equal(fs.readFileSync(path.join(dest, 'secrets', 'pg_password'), 'utf8'), 'keep'); assert.equal(fs.readFileSync(path.join(dest, '.env'), 'utf8'), 'KEEP=1\n');
  fs.rmSync(base, { recursive: true, force: true });
});

test.after(() => { if (REPO) fs.rmSync(REPO.base, { recursive: true, force: true }); });
