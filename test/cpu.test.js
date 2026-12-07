'use strict';
// 0.6.1: a CPU without AVX2 (many VMs) must be reported plainly instead of crashing DuckDB with "Illegal instruction" (132).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { cpuLacksAvx2 } = require('../src/duck');

const withAvx2 = 'processor : 0\nflags\t\t: fpu vme sse4_2 avx avx2 bmi2\n';
const noAvx = 'processor : 0\nflags\t\t: fpu vme sse4_2 popcnt\n';
const avxOnly = 'processor : 0\nflags\t\t: fpu vme sse4_2 avx xsave\n';

test('cpuLacksAvx2 detects the missing flag on linux x64 only', () => {
  assert.equal(cpuLacksAvx2(withAvx2, 'linux', 'x64'), false);
  assert.equal(cpuLacksAvx2(noAvx, 'linux', 'x64'), true);
  assert.equal(cpuLacksAvx2(avxOnly, 'linux', 'x64'), true);          // AVX without AVX2 still crashes
  assert.equal(cpuLacksAvx2(noAvx, 'linux', 'arm64'), false);
  assert.equal(cpuLacksAvx2(noAvx, 'darwin', 'x64'), false);
  assert.equal(cpuLacksAvx2('', 'linux', 'x64'), false);              // unknown: let it try
});

test('installer check_cpu: stops with a plain message, or continues with --allow-no-avx2', { skip: process.arch !== 'x64' && 'x86_64 only' }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'obs-cpu-'));
  const fake = path.join(dir, 'cpuinfo'); fs.writeFileSync(fake, noAvx);
  // run check_cpu with grep pointed at the fake cpuinfo
  const script = (allow) => `source ./install-gt-edge-endpoint-manager.sh; UNATTENDED=true; ${allow ? 'ALLOW_NO_AVX2=true;' : ''} grep() { command grep "\${@/\\/proc\\/cpuinfo/${fake.replace(/\//g, '\\/')}}"; }; uname() { echo x86_64; }; check_cpu; echo "NO_AVX2=$NO_AVX2"`;
  const stop = spawnSync('bash', ['-c', script(false)], { cwd: path.join(__dirname, '..'), encoding: 'utf8' });
  assert.notEqual(stop.status, 0); assert.match(stop.stdout + stop.stderr, /does not report AVX2/); assert.match(stop.stdout, /Type: host/);
  const go = spawnSync('bash', ['-c', script(true)], { cwd: path.join(__dirname, '..'), encoding: 'utf8' });
  assert.equal(go.status, 0, go.stderr); assert.match(go.stdout, /NO_AVX2=true/);
});

test('fetch-duckdb-extensions.js never loads the native DuckDB library and --soft never fails the build', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', 'scripts', 'fetch-duckdb-extensions.js'), 'utf8');
  assert.doesNotMatch(src, /require\('@duckdb\/node-api'\)/);
  const vendor = path.join(__dirname, '..', 'vendor'); const hadVendor = fs.existsSync(vendor);
  const r = spawnSync(process.execPath, ['scripts/fetch-duckdb-extensions.js', '--soft', 'no_such_platform'], { cwd: path.join(__dirname, '..'), encoding: 'utf8', env: { ...process.env, HTTPS_PROXY: 'http://127.0.0.1:9', https_proxy: 'http://127.0.0.1:9' } });
  assert.equal(r.status, 0);
  assert.match(fs.readFileSync(path.join(__dirname, '..', 'Dockerfile'), 'utf8'), /fetch-duckdb-extensions\.js --soft/);
  if (!hadVendor) fs.rmSync(vendor, { recursive: true, force: true });   // never delete extensions that were fetched before
});
