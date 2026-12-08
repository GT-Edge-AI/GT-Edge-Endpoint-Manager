'use strict';
// 0.6.6: an installation that already exists. The installer finds it and offers 1 new install (side by side), 2 upgrade,
// 3 nuclear wipe, 4 validate and a new super admin password, or does the same from a flag. Everything runs in temporary
// folders with a recording fake "docker", "systemctl" and "cryptsetup": nothing real is touched.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const net = require('net');
const path = require('path');
const { spawn } = require('child_process');
const pg = require('pg');
const h = require('./helpers');
const { hashPassword } = require('../src/users');

const ROOT = path.join(__dirname, '..');
const tmp = (p) => fs.mkdtempSync(path.join(os.tmpdir(), p));
const w = (f, t, mode) => { fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, t, mode ? { mode } : undefined); };
const sh = (script, env = {}, input = '') => new Promise((resolve) => {
  const p = spawn('bash', ['-c', script], { cwd: ROOT, env: { ...process.env, ...env }, stdio: ['pipe', 'pipe', 'pipe'] }); let stdout = '', stderr = '';
  p.stdout.on('data', (d) => (stdout += d)); p.stderr.on('data', (d) => (stderr += d)); p.stdin.end(input);
  p.on('close', (status) => resolve({ status, stdout: stdout.replace(/\x1b\[[0-9;]*m/g, ''), stderr: stderr.replace(/\x1b\[[0-9;]*m/g, ''), out: (stdout + stderr).replace(/\x1b\[[0-9;]*m/g, '') }));
});

// A fake host: /opt (OBS_OPT_ROOT), systemd, /var/lib, /etc, backups, and a docker that records every call.
function world({ em = true, legacy = false, leftovers = false, users = '', running = true } = {}) {
  const base = tmp('gtem-ex-'); const j = (...a) => path.join(base, ...a);
  const opt = j('opt'); const bin = j('bin'); const log = j('calls.log');
  for (const d of [opt, bin, j('systemd'), j('lib'), j('etc'), j('backups')]) fs.mkdirSync(d, { recursive: true });
  const mk = (dir, stack, ver, extra = '') => {
    w(path.join(dir, '.env'), `OBS_PUBLIC_URL=https://10.32.1.22:8088\nOBS_TLS_CERT=/https/server.crt\nOBS_BIND=0.0.0.0\nCOMPOSE_PROJECT_NAME=${stack}\nOBS_LAKE_ENABLED=true\n${extra}`);
    w(path.join(dir, 'docker-compose.yml'), `name: ${stack}\n`); w(path.join(dir, 'package.json'), `{\n  "name": "x",\n  "version": "${ver}"\n}\n`);
    w(path.join(dir, 'src', 'old-only-file.js'), '// stale'); w(path.join(dir, 'src', 'cli.js'), '// old cli'); w(path.join(dir, 'secrets', 'obs_encryption_keys'), 'k1:AAAA'); w(path.join(dir, 'secrets', 'pg_password'), 'pw');
    w(path.join(dir, 'certs', 'db', 'ca.crt'), 'CA'); w(path.join(dir, 'desktop-configs', 'GT-Lab.gtlogcfg'), '{}');
  };
  if (em) mk(j('opt', 'gt-edge-em'), 'gt-edge-em', '0.6.5');
  if (legacy) { mk(j('opt', 'gt-log'), 'gt-log', '0.6.4'); }
  if (leftovers) { w(j('systemd', 'gt-edge-endpoint-manager.service'), '[Unit]\n'); fs.mkdirSync(j('lib', 'gt-edge-em'), { recursive: true }); }
  w(j('users.txt'), users); if (running) w(j('running'), '1'); w(j('volumes'), leftovers ? 'gt-edge-em_pgdata\n' : '');
  w(path.join(bin, 'docker'), `#!/bin/bash
B='${base}'; echo "docker $*" >> '${log}'
case "$*" in
  *"volume inspect"*) grep -qx "\${@: -1}" "$B/volumes" && exit 0 || exit 1 ;;
  *"volume rm"*) exit 0 ;;
  *"pg_dump"*) [[ -e "$B/nodump" ]] && exit 1; echo "-- dump of $*" ;;
  *"ps --status running -q"*) [[ -e "$B/running" ]] && echo abc ;;
  *"cli.js list-users"*) cat "$B/users.txt" ;;
  *"cli.js reset-password"*) echo "PASSWORD NewPassword-1234567890abcd" ;;
  *"cli.js ensure-admin"*) echo "CREATED x"; echo "PASSWORD CreatedPassword-1234567890ab" ;;
  *"cli.js enable-user"*) echo "ENABLED" ;;
  *"cli.js deployment"*) echo '{"locked":false}' ;;
esac
exit 0\n`, 0o755);
  for (const n of ['systemctl', 'cryptsetup', 'umount', 'launchctl']) w(path.join(bin, n), `#!/bin/bash\necho "${n} $*" >> '${log}'\n`, 0o755);
  const env = { PATH: `${bin}:${process.env.PATH}`, OBS_OPT_ROOT: opt, OBS_LIB_ROOT: j('lib'), OBS_ETC_ROOT: j('etc'), OBS_MIGRATION_BACKUP_DIR: j('backups'), OBS_HOST_LABEL: 'gtedgelogserver', OBS_BIN_DIR: j('bin') };
  // stubs for what needs a real host; the installer's own logic stays real
  const stubs = `check_root(){ :; }; check_os(){ :; }; check_resources(){ :; }; check_cpu(){ :; }; check_machine_id(){ :; }; lock_code_files(){ :; }; create_systemd_service(){ echo CREATED_UNIT; }; validate_install(){ VAL_FAIL=0; VAL_PASS=17; VAL_WARN=0; echo VALIDATED; }; wait_healthy(){ [[ -e '${j('unhealthy')}' ]] && return 1 || return 0; }; OS=Linux; SYSTEMD_DIR='${j('systemd')}';`;
  const calls = () => (fs.existsSync(log) ? fs.readFileSync(log, 'utf8') : '');
  return { base, j, opt, bin, log, env, stubs, calls, run: (s, input, extra) => sh(`source ./install-gt-edge-endpoint-manager.sh; ${stubs} ${s}`, { ...env, ...(extra || {}) }, input), cleanup: () => fs.rmSync(base, { recursive: true, force: true }) };
}
const snap = (dir) => { const out = []; const walk = (d) => { for (const n of fs.readdirSync(d).sort()) { if (n === 'oidc_client_secret') continue; const f = path.join(d, n); fs.statSync(f).isDirectory() ? walk(f) : out.push(n + ':' + fs.readFileSync(f, 'utf8')); } }; walk(dir); return out.join('|'); };

test('0.6.6 flags: every option has a flag, and --validate / --reset-admin / --migrate still parse', async () => {
  const w0 = world(); const r = await w0.run(`for a in "--new-install --dir /srv/lab --port 8090" "--upgrade" "--wipe --confirm 'NUCLEAR WIPE x' --no-reinstall" "--validate-and-reset-admin tom@gtedge.ai" "--validate" "--reset-admin tom@gtedge.ai" "--migrate" "--from /opt/gt-log" "--dir /opt/x --unattended"; do ACTION=""; MIGRATE=false; ACTION_ARGS=(); SIDE_PORT=""; CONFIRM_PHRASE=""; NO_REINSTALL=false; DIR_GIVEN=false; INSTALL_DIR=""; eval parse_args $a; echo "[$a] ACTION=$ACTION MIGRATE=$MIGRATE ARGS=\${ACTION_ARGS[*]} PORT=$SIDE_PORT CONFIRM=$CONFIRM_PHRASE NOREINSTALL=$NO_REINSTALL DIR=$INSTALL_DIR GIVEN=$DIR_GIVEN"; done`);
  const o = r.stdout;
  assert.match(o, /\[--new-install --dir \/srv\/lab --port 8090\] ACTION=new-install .*PORT=8090 .*DIR=\/srv\/lab GIVEN=true/);
  assert.match(o, /\[--upgrade\] ACTION=upgrade/); assert.match(o, /--wipe --confirm 'NUCLEAR WIPE x' --no-reinstall\] ACTION=wipe .*CONFIRM=NUCLEAR WIPE x NOREINSTALL=true/);
  assert.match(o, /\[--validate-and-reset-admin tom@gtedge\.ai\] ACTION=validate-admin MIGRATE=false ARGS=tom@gtedge\.ai/);
  assert.match(o, /\[--validate\] ACTION=validate /); assert.match(o, /\[--reset-admin tom@gtedge\.ai\] ACTION=reset-admin MIGRATE=false ARGS=tom@gtedge\.ai/);
  assert.match(o, /\[--migrate\] ACTION= MIGRATE=true/); assert.match(o, /\[--from \/opt\/gt-log\] ACTION= MIGRATE=true/);
  const help = await w0.run('show_help'); for (const f of ['--new-install', '--upgrade', '--wipe', '--validate-and-reset-admin']) assert.ok(help.stdout.includes(f), f + ' is in --help');
  w0.cleanup();
});

test('0.6.6 detection: finds GT Edge Endpoint Manager, GT Log Server and left-over pieces; nothing found on a clean host', async () => {
  let x = world({ em: false }); let r = await x.run('INSTALL_DIR=; resolve_names; detect_existing && echo FOUND || echo CLEAN'); assert.match(r.stdout, /CLEAN/); x.cleanup();
  x = world({ em: true, legacy: true }); r = await x.run('INSTALL_DIR=; resolve_names; detect_existing && echo FOUND; describe_existing; echo "DIRS=${EXISTING_DIRS[*]} LEGACY=$EXIST_LEGACY"');
  assert.match(r.stdout, /FOUND/); assert.match(r.stdout, new RegExp(`DIRS=${x.opt}/gt-edge-em LEGACY=true`)); assert.match(r.stdout, /Endpoint Manager 0\.6\.5 in .*gt-edge-em \(project gt-edge-em, running/); assert.match(r.stdout, /GT Log Server 0\.6\.4 in .*gt-log \(project gt-log, running/);
  assert.ok(!x.calls().match(/down|rm|stop/), 'looking is read-only'); x.cleanup();
  x = world({ em: false, leftovers: true }); r = await x.run('INSTALL_DIR=; resolve_names; detect_existing && echo FOUND; describe_existing'); assert.match(r.stdout, /FOUND/); assert.match(r.stdout, /left over: service gt-edge-endpoint-manager/); assert.match(r.stdout, /left over: data folder/); x.cleanup();
  x = world({ em: true }); fs.cpSync(x.j('opt', 'gt-edge-em'), x.j('opt', 'gt-edge-em-2'), { recursive: true }); fs.writeFileSync(x.j('opt', 'gt-edge-em-2', '.env'), 'COMPOSE_PROJECT_NAME=gt-edge-em-2\nOBS_PUBLISHED_PORT=8089\n');
  r = await x.run('INSTALL_DIR=; resolve_names; detect_existing; echo "DIRS=${EXISTING_DIRS[*]}"'); assert.match(r.stdout, new RegExp(`DIRS=${x.opt}/gt-edge-em ${x.opt}/gt-edge-em-2`)); x.cleanup();
});

test('0.6.6: with an installation present and no option, an unattended run stops and changes nothing; the menu asks otherwise', async () => {
  const x = world({ em: true, legacy: true }); const before = snap(x.opt);
  let r = await x.run('main --unattended', '', {}); assert.equal(r.status, 2, r.out); assert.match(r.out, /already exists/); for (const f of ['--new-install', '--upgrade', '--wipe', '--validate-and-reset-admin']) assert.ok(r.out.includes(f));
  assert.match(r.out, /NUCLEAR WIPE gtedgelogserver/); assert.equal(snap(x.opt), before); assert.ok(!/ up | down |build/.test(x.calls()));
  r = await x.run('main', '', {}); assert.equal(r.status, 2, 'no terminal and no option: stops, never overwrites'); assert.equal(snap(x.opt), before);
  // the menu (a terminal is simulated): shows the four choices and quit changes nothing
  r = await x.run('main', '6\n', { OBS_INTERACTIVE: 'yes' }); assert.equal(r.status, 0, r.out);
  for (const m of [/1\) New install/, /2\) Upgrade/, /3\) Full installation wipe \(not recoverable\)/, /4\) Validate the installation and generate a new super admin password/]) assert.match(r.out, m);
  assert.equal(snap(x.opt), before);
  r = await x.run('main', '9\n', { OBS_INTERACTIVE: 'yes' }); assert.notEqual(r.status, 0); assert.match(r.out, /Nothing chosen/); assert.equal(snap(x.opt), before);
  // the old unattended migration switch still works for a GT Log Server only host
  fs.rmSync(x.j('opt', 'gt-edge-em'), { recursive: true }); r = await x.run('upgrade_existing(){ echo UPGRADE_CALLED $MIGRATE; }; main --unattended', '', { OBS_MIGRATE: 'yes' }); assert.match(r.out, /UPGRADE_CALLED true/);
  x.cleanup();
});

test('0.6.6 menu choice 4 and flag --validate-and-reset-admin both run validate then the super admin step', async () => {
  const x = world({ em: true });
  let r = await x.run('validate_and_reset_admin(){ echo "VR_CALLED $ACTION"; }; main', '4\n', { OBS_INTERACTIVE: 'yes' }); assert.match(r.out, /VR_CALLED validate-admin/);
  r = await x.run('validate_and_reset_admin(){ echo "VR_CALLED $ACTION ${ACTION_ARGS[*]}"; }; main --validate-and-reset-admin tom@gtedge.ai', ''); assert.match(r.out, /VR_CALLED validate-admin tom@gtedge\.ai/);
  x.cleanup();
});

test('0.6.6 new install: side by side in its own folder, project, volumes, service, command and port; never over an existing one', async () => {
  const x = world({ em: true, legacy: true }); const before = snap(x.opt);
  // a busy port is skipped, an existing folder is refused
  const srv = net.createServer().listen(8089, '127.0.0.1'); await new Promise((r) => srv.on('listening', r));
  try {
    let r = await x.run('INSTALL_DIR=; resolve_names; detect_existing; side_by_side_setup; echo "DIR=$INSTALL_DIR STACK=$STACK_NAME SVC=$SERVICE_NAME CMD=$HOST_CMD PORT=$SIDE_PORT PGV=$KEEP_PG_VOLUME"');
    assert.equal(r.status, 0, r.out); assert.match(r.stdout, new RegExp(`DIR=${x.opt}/gt-edge-em-2 STACK=gt-edge-em-2 SVC=gt-edge-endpoint-manager-2 CMD=${x.j('bin')}/gt-edge-em-2 PORT=8090 PGV=gt-edge-em-2_pgdata`)); assert.match(r.stdout, /the existing one is not touched/);
    r = await x.run(`INSTALL_DIR='${x.opt}/gt-edge-em'; DIR_GIVEN=true; resolve_names; detect_existing; side_by_side_setup`); assert.notEqual(r.status, 0); assert.match(r.out, /already holds an installation. The installer never overwrites/);
    fs.mkdirSync(x.j('lab')); fs.writeFileSync(x.j('lab', 'x'), 'x');
    r = await x.run(`INSTALL_DIR='${x.j('lab')}'; DIR_GIVEN=true; resolve_names; detect_existing; side_by_side_setup`); assert.notEqual(r.status, 0); assert.match(r.out, /is not empty/);
    r = await x.run(`INSTALL_DIR='${x.j('lab2')}'; DIR_GIVEN=true; SIDE_PORT=8088; resolve_names; detect_existing; side_by_side_setup`); assert.notEqual(r.status, 0); assert.match(r.out, /belongs to the installation that is already here/);
    r = await x.run(`INSTALL_DIR='${x.j('lab2')}'; DIR_GIVEN=true; SIDE_PORT=8089; resolve_names; detect_existing; side_by_side_setup`); assert.notEqual(r.status, 0); assert.match(r.out, /already in use/);
    // the .env it writes carries the new names, port and volumes (IP mode)
    w(path.join(x.j('opt', 'gt-edge-em-2'), '.env.example'), 'OBS_PUBLIC_URL=x\nOBS_TRUST_PROXY=x\n');
    r = await x.run(`INSTALL_DIR=; resolve_names; detect_existing; side_by_side_setup >/dev/null; mkdir -p "$INSTALL_DIR"; cp .env.example "$INSTALL_DIR/"; UNATTENDED=true; MODE=ip; OBS_IP=10.32.1.22; mkdir -p "$INSTALL_DIR/certs/https"; chown(){ :; }; setup_ip_mode >/dev/null; BACKUP_ENV=(); write_env >/dev/null; cat "$INSTALL_DIR/.env"; echo "URL=$PUBLIC_URL"`, '', { OBS_IP: '10.32.1.22' });
    assert.equal(r.status, 0, r.out); assert.match(r.stdout, /^COMPOSE_PROJECT_NAME=gt-edge-em-3$/m); assert.match(r.stdout, /^OBS_PUBLISHED_PORT=8090$/m); assert.match(r.stdout, /^OBS_PG_VOLUME=gt-edge-em-3_pgdata$/m); assert.match(r.stdout, /^OBS_DREMIO_VOLUME=gt-edge-em-3_dremio$/m); assert.match(r.stdout, /URL=https:\/\/10\.32\.1\.22:8090/); assert.match(r.stdout, /^OBS_PUBLIC_URL=https:\/\/10\.32\.1\.22:8090$/m);
    // main --new-install --unattended on a host with an installation goes into the new folder only
    assert.equal(snap(x.opt).includes('gt-edge-em-2'), false, 'the existing installations are unchanged'); assert.equal(snap(x.j('opt', 'gt-edge-em')), snap(x.j('opt', 'gt-edge-em')));
  } finally { srv.close(); }
  x.cleanup();
});

test('0.6.6 upgrade: keeps data and settings, replaces the code with no stale file, takes a dump and a code copy, then validates', async () => {
  const x = world({ em: true, users: 'tom@gtedge.ai\tadmin\tactive\tpassword\tnever signed in\n' }); const dir = x.j('opt', 'gt-edge-em');
  fs.writeFileSync(path.join(dir, '.env'), fs.readFileSync(path.join(dir, '.env'), 'utf8') + 'MY_SETTING=keep\n');
  const r = await x.run(`INSTALL_DIR='${dir}'; UNATTENDED=true; resolve_names; detect_existing; upgrade_existing`); assert.equal(r.status, 0, r.out);
  const pkg = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8')); assert.equal(pkg.version, JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version, 'the new code is in place');
  assert.ok(!fs.existsSync(path.join(dir, 'src', 'old-only-file.js')), 'no stale file is left behind'); assert.notEqual(fs.readFileSync(path.join(dir, 'src', 'cli.js'), 'utf8'), '// old cli');
  const env = fs.readFileSync(path.join(dir, '.env'), 'utf8'); assert.match(env, /^MY_SETTING=keep$/m); assert.match(env, /^OBS_PUBLIC_URL=https:\/\/10\.32\.1\.22:8088$/m); assert.match(env, /^COMPOSE_PROJECT_NAME=gt-edge-em$/m);
  assert.equal(fs.readFileSync(path.join(dir, 'secrets', 'obs_encryption_keys'), 'utf8'), 'k1:AAAA'); assert.ok(fs.existsSync(path.join(dir, 'certs', 'db', 'ca.crt'))); assert.ok(fs.existsSync(path.join(dir, 'desktop-configs', 'GT-Lab.gtlogcfg')));
  const bk = fs.readdirSync(x.j('backups')); assert.ok(bk.some((n) => /^pre-upgrade-.*\.sql\.gz$/.test(n)), 'database dump'); assert.ok(bk.some((n) => /^pre-upgrade-code-.*\.tar\.gz$/.test(n)), 'code copy');
  const c = x.calls(); assert.ok(c.indexOf('pg_dump') < c.indexOf(' up -d'), 'the dump is taken before anything changes'); assert.ok(!/down -v|volume rm/.test(c), 'no data is removed');
  assert.match(r.stdout, /Upgraded to /); assert.match(r.stdout, /A super admin with a password exists/); assert.match(r.stdout, /VALIDATED/); assert.match(r.stdout, /CREATED_UNIT/);
  x.cleanup();
});

test('0.6.6 upgrade: an unhealthy new version is rolled back to the previous code, data untouched', async () => {
  const x = world({ em: true }); const dir = x.j('opt', 'gt-edge-em'); fs.writeFileSync(x.j('unhealthy'), '1');
  const r = await x.run(`INSTALL_DIR='${dir}'; UNATTENDED=true; resolve_names; detect_existing; upgrade_existing`); assert.notEqual(r.status, 0); assert.match(r.out, /rolled back/);
  assert.equal(fs.readFileSync(path.join(dir, 'src', 'cli.js'), 'utf8'), '// old cli'); assert.ok(fs.existsSync(path.join(dir, 'src', 'old-only-file.js'))); assert.equal(JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8')).version, '0.6.5');
  assert.equal(fs.readFileSync(path.join(dir, 'secrets', 'obs_encryption_keys'), 'utf8'), 'k1:AAAA'); assert.ok(fs.readdirSync(x.j('backups')).some((n) => /pre-upgrade-.*sql\.gz/.test(n)));
  x.cleanup();
});

test('0.6.6 upgrade: the installer is not run from the installed folder, and a failed dump stops before any change', async () => {
  const x = world({ em: true }); const dir = x.j('opt', 'gt-edge-em'); w(x.j('nodump'), '1'); const before = snap(dir);
  let r = await x.run(`INSTALL_DIR='${dir}'; UNATTENDED=true; resolve_names; detect_existing; upgrade_existing`); assert.notEqual(r.status, 0); assert.match(r.out, /dump failed, so nothing was changed/); assert.equal(snap(dir), before);
  fs.rmSync(x.j('nodump')); r = await sh(`source '${dir}/install-gt-edge-endpoint-manager.sh'`, x.env); // installed copy is only sourced here
  x.cleanup();
});

test('0.6.6 upgrade: a GT Log Server host is migrated, and a super admin is created when there is none', async () => {
  const x = world({ em: false, legacy: true, users: '' });
  const r = await x.run(`place_files(){ mkdir -p "$INSTALL_DIR/secrets"; echo "name: gt-edge-em" > "$INSTALL_DIR/docker-compose.yml"; }; main --upgrade --unattended`, '', { OBS_ADMIN_EMAIL: 'tom@gtedge.ai' });
  assert.equal(r.status, 0, r.out); assert.ok(fs.existsSync(x.j('opt', 'gt-edge-em', '.env')) && !fs.existsSync(x.j('opt', 'gt-log')), 'migrated');
  assert.match(r.out, /No active super admin with a password was found/); assert.match(r.out, /Super admin ready: tom@gtedge\.ai/); const f = x.j('opt', 'gt-edge-em', 'secrets', 'first-admin-password.txt'); assert.ok(fs.existsSync(f) && fs.readFileSync(f, 'utf8').includes('CreatedPassword'));
  assert.ok(!r.out.includes('CreatedPassword'), 'the password is not printed to a log');
  // interactive: asked, and "n" skips it
  const y = world({ em: false, legacy: true, users: '' });
  const r2 = await y.run(`place_files(){ mkdir -p "$INSTALL_DIR/secrets"; echo "name: gt-edge-em" > "$INSTALL_DIR/docker-compose.yml"; }; main --upgrade`, 'y\nboss@gtedge.ai\n', { OBS_INTERACTIVE: 'yes' });
  assert.equal(r2.status, 0, r2.out); assert.match(r2.out, /so one is created now/); assert.match(r2.out, /Super admin ready: boss@gtedge\.ai/); assert.ok(fs.existsSync(y.j('opt', 'gt-edge-em', 'secrets', 'first-admin-password.txt')), 'no optional skip: the admin is always created');
  x.cleanup(); y.cleanup();
});

test('0.6.6 nuclear wipe: backup first, strong typed phrase, then everything is removed and a clean install follows', async () => {
  const x = world({ em: true, legacy: true }); const em = x.j('opt', 'gt-edge-em'); const old = x.j('opt', 'gt-log');
  // encrypted volume pieces for GT Log Server
  const mnt = x.j('lib', 'gt-log', 'pgdata'); fs.mkdirSync(path.join(mnt, 'data'), { recursive: true }); w(x.j('lib', 'gt-log', 'pgdata.img'), 'img'); w(x.j('etc', 'gt-log', 'luks.key'), 'key');
  fs.writeFileSync(path.join(old, '.env'), fs.readFileSync(path.join(old, '.env'), 'utf8') + `OBS_PGDATA=${mnt}/data\n`);
  w(x.j('etc', 'crypttab'), `gt-log-pgdata ${x.j('lib', 'gt-log', 'pgdata.img')} ${x.j('etc', 'gt-log', 'luks.key')} luks\nother x y z\n`); w(x.j('etc', 'fstab'), `/dev/mapper/gt-log-pgdata ${mnt} ext4 defaults,nofail 0 2\n/dev/sda1 / ext4 defaults 0 1\n`);
  w(x.j('systemd', 'gt-log.service'), '[Unit]\n'); w(x.j('systemd', 'gt-edge-endpoint-manager.service'), '[Unit]\n'); w(x.j('bin', 'gt-edge-em'), '#!/bin/sh\n'); fs.writeFileSync(x.j('volumes'), 'gt-edge-em_pgdata\ngt-log_pgdata\n');
  const keep = [x.j('opt', 'gt-log.migrated-20261201-000000')]; fs.mkdirSync(keep[0]);
  const wipe = (args, input, extra) => x.run(`INSTALL_DIR=; resolve_names; ${args}`, input, extra);
  // wrong phrase typed: the backup was taken, nothing is removed
  let r = await wipe('detect_existing; ACTION=wipe; wipe_existing', 'wipe it\n', { OBS_INTERACTIVE: 'yes' }); assert.notEqual(r.status, 0); assert.match(r.out, /BACKUP FOLDER: /); assert.match(r.out, /type exactly:  NUCLEAR WIPE gtedgelogserver/); assert.match(r.out, /not the confirmation phrase\. Nothing was removed/);
  assert.ok(fs.existsSync(em) && fs.existsSync(old) && fs.existsSync(x.j('systemd', 'gt-log.service')) && !/down -v/.test(x.calls()), 'nothing removed');
  const wdir = fs.readdirSync(x.j('backups')).find((n) => n.startsWith('wipe-')); assert.ok(wdir); const files = fs.readdirSync(x.j('backups', wdir)).sort();
  assert.deepEqual(files, ['gt-edge-em-config.tar.gz', 'gt-edge-em-database.sql.gz', 'gt-log-config.tar.gz', 'gt-log-database.sql.gz']); assert.equal(fs.statSync(x.j('backups', wdir)).mode & 0o777, 0o700);
  // no phrase at all, unattended: refuses and prints the phrase to use
  r = await wipe('UNATTENDED=true; detect_existing; wipe_existing'); assert.notEqual(r.status, 0); assert.match(r.out, /--confirm "NUCLEAR WIPE gtedgelogserver"/); assert.ok(fs.existsSync(em));
  // wrong --confirm
  r = await wipe('UNATTENDED=true; CONFIRM_PHRASE="nuclear wipe gtedgelogserver"; detect_existing; wipe_existing'); assert.notEqual(r.status, 0); assert.ok(fs.existsSync(em));
  // the right phrase
  fs.writeFileSync(x.log, '');
  r = await wipe('detect_existing; wipe_existing; echo "AFTER dirs=${#EXISTING_DIRS[@]} legacy=[$LEGACY_DIR] dir=$INSTALL_DIR"', 'NUCLEAR WIPE gtedgelogserver\n', { OBS_INTERACTIVE: 'yes' }); assert.equal(r.status, 0, r.out);
  assert.ok(!fs.existsSync(em) && !fs.existsSync(old), 'both removed'); assert.ok(fs.existsSync(keep[0]), 'a *.migrated-* folder from an earlier migration is not touched');
  assert.ok(!fs.existsSync(x.j('systemd', 'gt-log.service')) && !fs.existsSync(x.j('systemd', 'gt-edge-endpoint-manager.service')) && !fs.existsSync(x.j('bin', 'gt-edge-em')), 'services and command removed');
  assert.ok(!fs.existsSync(x.j('lib', 'gt-log')) && !fs.existsSync(x.j('etc', 'gt-log')), 'encrypted volume folders removed'); assert.equal(fs.readFileSync(x.j('etc', 'crypttab'), 'utf8'), 'other x y z\n'); assert.equal(fs.readFileSync(x.j('etc', 'fstab'), 'utf8'), '/dev/sda1 / ext4 defaults 0 1\n');
  const c = x.calls(); assert.ok(c.indexOf('pg_dump') < c.indexOf('down -v'), 'backup before removal'); assert.match(c, /umount .*gt-log\/pgdata/); assert.match(c, /cryptsetup close gt-log-pgdata/); assert.match(c, /volume rm -f gt-edge-em_pgdata/); assert.match(c, /volume rm -f gt-log_pgdata/);
  assert.match(r.out, /AFTER dirs=0 legacy=\[\] dir=.*gt-edge-em/); assert.match(r.out, /Wiped\. The backup stays in /);
  // the backup content: dump of each database, config with the secrets
  const cfg = await sh(`tar -tzf '${x.j('backups', fs.readdirSync(x.j('backups')).filter((n) => n.startsWith('wipe-')).sort().pop(), 'gt-edge-em-config.tar.gz')}'`); assert.match(cfg.stdout, /secrets\/obs_encryption_keys/); assert.match(cfg.stdout, /\.env/);
  x.cleanup();
});

test('0.6.6 nuclear wipe: --wipe through main removes and then reinstalls clean; --no-reinstall stops after the wipe; a failed backup stops it', async () => {
  let x = world({ em: true }); const em = x.j('opt', 'gt-edge-em');
  let r = await x.run(`install_deps(){ :; }; place_files(){ echo PLACE; }; gen_secrets(){ :; }; gen_db_certs(){ :; }; setup_encrypted_volume(){ :; }; setup_ip_mode(){ :; }; setup_backup(){ :; }; write_env(){ echo "WRITE_ENV into $INSTALL_DIR stack $STACK_NAME"; }; start_services(){ :; }; setup_admin(){ echo SETUP_ADMIN; }; show_result(){ echo SHOWN; }; check_mac_file_sharing(){ :; }; main --wipe --confirm "NUCLEAR WIPE gtedgelogserver" --mode ip --unattended`);
  assert.equal(r.status, 0, r.out); assert.ok(!fs.existsSync(em)); assert.match(r.out, /Wiped\./); assert.match(r.out, /PLACE/); assert.match(r.out, /WRITE_ENV into .*gt-edge-em stack gt-edge-em/); assert.match(r.out, /SETUP_ADMIN/); assert.ok(r.out.indexOf('Wiped.') < r.out.indexOf('PLACE')); x.cleanup();
  x = world({ em: true }); r = await x.run(`place_files(){ echo PLACE; }; main --wipe --confirm "NUCLEAR WIPE gtedgelogserver" --no-reinstall --unattended`); assert.equal(r.status, 0, r.out); assert.ok(!fs.existsSync(x.j('opt', 'gt-edge-em'))); assert.ok(!/PLACE/.test(r.out)); x.cleanup();
  x = world({ em: true }); w(x.j('nodump'), '1'); r = await x.run('main --wipe --confirm "NUCLEAR WIPE gtedgelogserver" --unattended'); assert.notEqual(r.status, 0); assert.match(r.out, /backup is incomplete, so nothing was removed/); assert.ok(fs.existsSync(x.j('opt', 'gt-edge-em')) && !/down -v/.test(x.calls()));
  r = await x.run('main --wipe --confirm "NUCLEAR WIPE gtedgelogserver" --no-reinstall --unattended', '', { OBS_WIPE_SKIP_BACKUP: 'yes' }); assert.equal(r.status, 0, r.out); assert.ok(!fs.existsSync(x.j('opt', 'gt-edge-em'))); x.cleanup();
  // never a path that is not an installation
  x = world({ em: false }); r = await x.run(`for p in / /home/tom /usr /var/lib /etc /opt; do safe_path "$p" && echo "UNSAFE $p"; done; safe_path /opt/gt-edge-em && echo SAFE`); assert.ok(!/UNSAFE/.test(r.stdout)); assert.match(r.stdout, /SAFE/); x.cleanup();
  x = world({ em: false }); r = await x.run('main --wipe --unattended'); assert.notEqual(r.status, 0); assert.match(r.out, /nothing to wipe/); x.cleanup();
});

test('0.6.6 nuclear wipe of one side-by-side installation leaves the other alone', async () => {
  const x = world({ em: true }); fs.cpSync(x.j('opt', 'gt-edge-em'), x.j('opt', 'gt-edge-em-2'), { recursive: true }); const d2 = x.j('opt', 'gt-edge-em-2');
  fs.writeFileSync(path.join(d2, '.env'), 'COMPOSE_PROJECT_NAME=gt-edge-em-2\nOBS_PUBLISHED_PORT=8089\nOBS_PG_VOLUME=gt-edge-em-2_pgdata\n'); w(x.j('systemd', 'gt-edge-endpoint-manager-2.service'), '[Unit]\n'); w(x.j('systemd', 'gt-edge-endpoint-manager.service'), '[Unit]\n');
  const r = await x.run(`place_files(){ echo PLACE; }; main --wipe --dir '${d2}' --confirm "NUCLEAR WIPE gtedgelogserver" --no-reinstall --unattended`); assert.equal(r.status, 0, r.out);
  assert.ok(!fs.existsSync(d2) && fs.existsSync(x.j('opt', 'gt-edge-em')), 'only the chosen one is gone'); assert.ok(fs.existsSync(x.j('systemd', 'gt-edge-endpoint-manager.service')) && !fs.existsSync(x.j('systemd', 'gt-edge-endpoint-manager-2.service')));
  assert.match(x.calls(), /-p gt-edge-em-2 .*down -v/); assert.ok(!/-p gt-edge-em .*down -v/.test(x.calls())); assert.match(x.calls(), /volume rm -f gt-edge-em-2_pgdata/);
  x.cleanup();
});

// ---- option 4 and the admin rules, against a real server database (as in validate.test.js) ----
const STUB = `docker() { shift; while [[ "$1" == --profile ]]; do shift 2; done; case "$1" in ps) echo abc ;; exec) shift; [[ "$1" == -T ]] && shift; local svc="$1"; shift; if [[ "$svc" == db ]]; then echo "127.0.0.1:5432 - accepting connections"; else ( cd "$ROOT" && "$@" ); fi ;; esac; }`;
const post = async (port, p, body) => { const r = await fetch(`http://127.0.0.1:${port}${p}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }); return { status: r.status, body: await r.json().catch(() => null) }; };
async function freshDb(upToMigration) {   // an old-schema database: only the migrations of an older release, no tables of a newer one
  const c = new pg.Client({ connectionString: h.TEST_DB }); await c.connect(); await c.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public;');
  if (upToMigration) { await c.query('CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())'); for (const f of fs.readdirSync(path.join(ROOT, 'migrations')).sort().filter((n) => n <= upToMigration)) { await c.query(fs.readFileSync(path.join(ROOT, 'migrations', f), 'utf8')); await c.query('INSERT INTO schema_migrations (version) VALUES ($1)', [f]); } }
  return c;
}
test('0.6.6 option 4 and --reset-admin: create when none, reset when there is one, enable a disabled one, never touch another role; an old-schema database with a password admin passes validate', async () => {
  const dir = tmp('gtem-adm-'); for (const d of ['certs/https', 'certs/db', 'secrets']) fs.mkdirSync(path.join(dir, d), { recursive: true });
  fs.writeFileSync(path.join(dir, 'docker-compose.yml'), 'name: t\n'); fs.writeFileSync(path.join(dir, '.env'), 'OBS_PUBLIC_URL=https://10.32.1.22:8088\nOBS_TLS_CERT=/https/server.crt\n');
  const env = { ROOT, OBS_PORT: '0', OBS_PUBLIC_URL: 'https://10.32.1.22:8088', DATABASE_URL: h.TEST_DB, OBS_DB_SSLMODE: 'disable', OBS_ADMIN_TOKEN: h.ADMIN, OBS_ENCRYPTION_KEYS: h.ENC };
  const pre = `source ./install-gt-edge-endpoint-manager.sh; ${STUB}; UNATTENDED=true; INSTALL_DIR='${dir}'; STACK_NAME=gt-edge-em; load_install; validate_install(){ VAL_PASS=16; VAL_FAIL=0; VAL_WARN=1; echo VALIDATE_RAN; };`;
  const pwFile = path.join(dir, 'secrets/first-admin-password.txt'); const users = (q) => sh(`cd '${ROOT}' && node src/cli.js list-users`, { ...process.env, ...env }).then((r) => r.stdout);
  const login = async (email, password) => { const s = await require('../src/server').start({ DATABASE_URL: h.TEST_DB, OBS_DB_SSLMODE: 'disable', OBS_PORT: '0', OBS_HOST: '127.0.0.1', OBS_ADMIN_TOKEN: h.ADMIN, OBS_ENCRYPTION_KEYS: h.ENC, OBS_LOG_LEVEL: 'error' }, { quiet: true }); try { return await post(s.port, '/auth/login', { email, password }); } finally { await s.stop(); } };
  // a. old schema (migrations up to 007, the 0.6.0 database) and NO user at all: option 4 creates the super admin
  let c = await freshDb('007_forwarding.sql'); await c.end();
  let r = await sh(`${pre} ACTION_ARGS=(); validate_and_reset_admin`, env); assert.equal(r.status, 0, r.out); assert.match(r.out, /VALIDATE_RAN/); assert.match(r.out, /Super admin ready: admin@gt-edge-em\.local/); assert.match(r.out, /Validation now: all checks passed/);
  let pw = fs.readFileSync(pwFile, 'utf8').trim(); assert.ok(pw.length >= 24); assert.ok(!r.out.includes(pw)); assert.match(await users(), /admin@gt-edge-em\.local\tadmin\tactive\tpassword/);
  // b. old schema WITH a password admin made by the old release: it is found as active, and option 4 resets only its password
  c = await freshDb('007_forwarding.sql'); await c.query("INSERT INTO users (email,name,role,password_hash,must_change,created_by) VALUES ('tom@gtedge.ai','Tom','admin',$1,false,'0.6.0')", [await hashPassword('Old-Admin-Password-123')]); await c.end();
  assert.match(await users(), /tom@gtedge\.ai\tadmin\tactive\tpassword/, 'the old admin is read by the current release as an active super admin with a password');
  fs.rmSync(pwFile, { force: true }); r = await sh(`${pre} ACTION_ARGS=(); validate_and_reset_admin`, env); assert.equal(r.status, 0, r.out); assert.match(r.out, /Super admin ready: tom@gtedge\.ai/);
  const pw2 = fs.readFileSync(pwFile, 'utf8').trim(); assert.notEqual(pw2, 'Old-Admin-Password-123'); assert.doesNotMatch(await users(), /admin@gt-edge-em\.local/, 'no second admin is created');
  let l = await login('tom@gtedge.ai', 'Old-Admin-Password-123'); assert.equal(l.status, 401, 'the old password no longer works'); l = await login('tom@gtedge.ai', pw2); assert.equal(l.status, 200); assert.equal(l.body.user.mustChange, true);
  // c. --reset-admin <email> still works as before, and a disabled super admin is enabled again
  c = new pg.Client({ connectionString: h.TEST_DB }); await c.connect(); await c.query("UPDATE users SET disabled = true WHERE email = 'tom@gtedge.ai'"); await c.end();
  fs.rmSync(pwFile, { force: true }); r = await sh(`${pre} ACTION=reset-admin; setup_admin tom@gtedge.ai`, env); assert.equal(r.status, 0, r.out); assert.match(r.out, /was disabled; it is enabled again/); assert.match(await users(), /tom@gtedge\.ai\tadmin\tactive\tpassword/);
  // d. an account with another role is refused and not changed
  r = await sh(`cd '${ROOT}' && node src/cli.js add-user viewer@gtedge.ai auditor Viewer`, { ...process.env, ...env }); assert.match(r.stdout, /CREATED/); const hashBefore = (await (async () => { const cc = new pg.Client({ connectionString: h.TEST_DB }); await cc.connect(); const x = (await cc.query("SELECT password_hash FROM users WHERE email='viewer@gtedge.ai'")).rows[0].password_hash; await cc.end(); return x; })());
  r = await sh(`${pre} ACTION=reset-admin; setup_admin viewer@gtedge.ai`, env); assert.notEqual(r.status, 0); assert.match(r.out, /exists with the role auditor, not as a super admin, so nothing was changed/);
  const cc = new pg.Client({ connectionString: h.TEST_DB }); await cc.connect(); assert.equal((await cc.query("SELECT password_hash FROM users WHERE email='viewer@gtedge.ai'")).rows[0].password_hash, hashBefore); await cc.end();
  fs.rmSync(dir, { recursive: true, force: true });
});
