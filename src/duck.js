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

// The prebuilt DuckDB engine needs an x86-64 CPU with AVX2 (Intel Haswell 2013 / AMD Excavator 2015 or newer). On a CPU
// without it the native library dies with "Illegal instruction" (exit 132), which would take the whole server down, so
// check first and fail with a plain message instead. VMs often hide AVX2: set the VM CPU type to "host" (Proxmox, KVM) or
// enable it in the hypervisor. arm64 is not affected.
function cpuLacksAvx2(cpuinfo, platform = process.platform, arch = process.arch) {
  if (platform !== 'linux' || arch !== 'x64') return false;
  if (typeof cpuinfo !== 'string' || !cpuinfo) return false;   // cannot tell: let it try
  const line = cpuinfo.split('\n').find((l) => /^flags\s*:/.test(l));
  if (!line) return false;
  return !/\savx2(\s|$)/.test(line);
}
function assertCpuSupported() {
  let info = ''; try { info = fs.readFileSync('/proc/cpuinfo', 'utf8'); } catch (_) { return; }
  if (cpuLacksAvx2(info)) throw new Error('This server\'s CPU does not report AVX2, which the streaming and archive engine (DuckDB) needs. If this is a virtual machine, set its CPU type to "host" (or enable AVX2) and restart it. Everything else in GT Endpoint Manager keeps working; only streaming to object storage and archive reads are unavailable.');
}

async function openDuck(cfg, { s3 = true } = {}) {
  assertCpuSupported();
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
module.exports = { openDuck, runTimed, extensionDir, EXT, cpuLacksAvx2 };
