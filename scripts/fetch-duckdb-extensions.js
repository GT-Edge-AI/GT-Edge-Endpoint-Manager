#!/usr/bin/env node
'use strict';
// Downloads the DuckDB extensions the server embeds (httpfs, iceberg, avro) for this DuckDB version and platform into
// vendor/duckdb-extensions, so the server never downloads code at run time. Run at image build (see Dockerfile).
//   node scripts/fetch-duckdb-extensions.js [--soft] [platform]     platform: linux_amd64 (default for x64) or linux_arm64
// The DuckDB version comes from the installed @duckdb/node-bindings package, so this script never loads the native
// DuckDB library: on a CPU without AVX2 (many VMs) loading it crashes with "Illegal instruction" (exit 132) (0.6.1).
// --soft: a failed download prints a warning and exits 0 (the build continues; streaming then needs this script re-run).
const fs = require('fs'); const path = require('path'); const https = require('https'); const zlib = require('zlib');
const { EXT } = require('../src/duck');
const args = process.argv.slice(2); const soft = args.includes('--soft'); const platArg = args.find((a) => !a.startsWith('--'));
function duckVersion() {
  const pkg = require.resolve('@duckdb/node-bindings/package.json', { paths: [path.join(__dirname, '..')] });
  const v = String(JSON.parse(fs.readFileSync(pkg, 'utf8')).version);   // e.g. 2.0.1-r.1 -> DuckDB v2.0.1
  const m = /^(\d+\.\d+\.\d+)/.exec(v); if (!m) throw new Error(`Cannot work out the DuckDB version from @duckdb/node-bindings ${v}`);
  return 'v' + m[1];
}
function defaultPlatform() {
  if (process.platform !== 'linux') throw new Error(`Pass the platform explicitly (linux_amd64 or linux_arm64); this is ${process.platform}`);
  if (process.arch === 'x64') return 'linux_amd64'; if (process.arch === 'arm64') return 'linux_arm64';
  throw new Error(`Unsupported CPU architecture ${process.arch}`);
}
const get = (url) => new Promise((res, rej) => { const q = https.get(url, { timeout: 60000 }, (r) => { if (r.statusCode !== 200) { r.resume(); return rej(new Error(`${url}: HTTP ${r.statusCode}`)); } const c = []; r.on('data', (d) => c.push(d)); r.on('end', () => res(Buffer.concat(c))); }); q.on('timeout', () => q.destroy(new Error(`${url}: timed out`))); q.on('error', rej); });
(async () => {
  const ver = duckVersion(); const platform = platArg || defaultPlatform();
  const dir = path.join(__dirname, '..', 'vendor', 'duckdb-extensions'); fs.mkdirSync(dir, { recursive: true });
  for (const e of EXT) {
    const buf = await get(`https://extensions.duckdb.org/${ver}/${platform}/${e}.duckdb_extension.gz`);
    fs.writeFileSync(path.join(dir, e + '.duckdb_extension'), zlib.gunzipSync(buf));
    console.log(`${e} ${ver} ${platform}: ok`);
  }
})().catch((e) => {
  if (soft) { console.warn(`WARNING: could not fetch the DuckDB extensions (${e.message}). The server still builds; streaming to object storage and archive reads need them: re-run "node scripts/fetch-duckdb-extensions.js" or rebuild with network access.`); process.exit(0); }
  console.error(e.message); process.exit(1);
});
