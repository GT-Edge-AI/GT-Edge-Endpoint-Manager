'use strict';
// Embedded DuckDB (in-process) with the httpfs and iceberg extensions, used internally to write Parquet and to read the
// Iceberg table in object storage. Users never see SQL; the server builds every statement itself.
const fs = require('fs');
const path = require('path');

const EXT = ['httpfs', 'avro', 'iceberg'];   // order matters: iceberg needs avro already loaded
function extensionDir(cfg) { return cfg.lake.extensionsDir || path.join(__dirname, '..', 'vendor', 'duckdb-extensions'); }
function extensionFile(dir, name) {
  const direct = path.join(dir, name + '.duckdb_extension'); if (fs.existsSync(direct)) return direct;
  return null;
}

async function openDuck(cfg, { s3 = true } = {}) {
  const { DuckDBInstance } = require('@duckdb/node-api');
  const inst = await DuckDBInstance.create(':memory:', { autoinstall_known_extensions: 'false', autoload_known_extensions: 'false', threads: String(cfg.lake.duckThreads || 2), memory_limit: cfg.lake.duckMemory || '512MB' });
  const con = await inst.connect();
  const dir = extensionDir(cfg);
  for (const e of EXT) {
    const f = extensionFile(dir, e);
    // only the vendored files are used (never a download or the user's ~/.duckdb), so every install runs the same code
    if (!f) throw new Error(`DuckDB extension "${e}" is missing from ${dir}. Run: node scripts/fetch-duckdb-extensions.js`);
    await con.run(`LOAD '${f.replace(/'/g, "''")}'`);
  }
  if (s3) {
    const b = cfg.backup; const q = (v) => `'${String(v).replace(/'/g, "''")}'`;
    const parts = [`TYPE s3`, `KEY_ID ${q(b.accessKeyId)}`, `SECRET ${q(b.secretAccessKey)}`, `REGION ${q(b.region || 'us-east-1')}`];
    if (b.endpoint) { const u = new URL(b.endpoint); parts.push(`ENDPOINT ${q(u.host + (u.pathname && u.pathname !== '/' ? u.pathname.replace(/\/$/, '') : ''))}`, `USE_SSL ${u.protocol === 'https:'}`); }
    const pathStyle = b.pathStyle !== undefined ? b.pathStyle : !!b.endpoint;
    parts.push(`URL_STYLE ${q(pathStyle ? 'path' : 'vhost')}`);
    await con.run(`CREATE OR REPLACE SECRET gt_lake (${parts.join(', ')})`);
  }
  return { inst, con, close: () => { try { con.closeSync && con.closeSync(); } catch (_) {} try { inst.closeSync && inst.closeSync(); } catch (_) {} } };
}

// Run with a timeout (interrupts the query).
async function runTimed(con, sql, ms = 30000) {
  let timer; const t = new Promise((_, rej) => { timer = setTimeout(() => { try { con.interrupt(); } catch (_) {} rej(Object.assign(new Error('archive query timed out'), { status: 504 })); }, ms); });
  try { return await Promise.race([con.runAndReadAll(sql), t]); } finally { clearTimeout(timer); }
}
module.exports = { openDuck, runTimed, extensionDir, EXT };
