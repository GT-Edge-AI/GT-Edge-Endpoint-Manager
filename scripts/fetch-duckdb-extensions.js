#!/usr/bin/env node
'use strict';
// Downloads the DuckDB extensions the server embeds (httpfs, iceberg, avro) for this DuckDB version and platform into
// vendor/duckdb-extensions, so the server never downloads code at run time. Run at image build (see Dockerfile).
//   node scripts/fetch-duckdb-extensions.js [platform]     platform: linux_amd64 (default for x64) or linux_arm64
const fs = require('fs'); const path = require('path'); const https = require('https'); const zlib = require('zlib');
const { EXT } = require('../src/duck');
(async () => {
  const { DuckDBInstance } = require('@duckdb/node-api');
  const inst = await DuckDBInstance.create(':memory:'); const con = await inst.connect();
  const ver = (await con.runAndReadAll('SELECT version() AS v')).getRowObjects()[0].v;
  const platform = process.argv[2] || (await con.runAndReadAll('PRAGMA platform')).getRowObjects()[0].platform;
  const dir = path.join(__dirname, '..', 'vendor', 'duckdb-extensions'); fs.mkdirSync(dir, { recursive: true });
  for (const e of EXT) {
    const url = `https://extensions.duckdb.org/${ver}/${platform}/${e}.duckdb_extension.gz`;
    const buf = await new Promise((res, rej) => https.get(url, (r) => { if (r.statusCode !== 200) return rej(new Error(`${url}: HTTP ${r.statusCode}`)); const c = []; r.on('data', (d) => c.push(d)); r.on('end', () => res(Buffer.concat(c))); }).on('error', rej));
    fs.writeFileSync(path.join(dir, e + '.duckdb_extension'), zlib.gunzipSync(buf));
    console.log(`${e} ${ver} ${platform}: ok`);
  }
})().catch((e) => { console.error(e.message); process.exit(1); });
