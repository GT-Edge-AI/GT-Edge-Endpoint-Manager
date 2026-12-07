'use strict';
// PostgreSQL access + migrations. Queries use $1, $2... placeholders (node-postgres).
const fs = require('fs');
const path = require('path');
const pg = require('pg');

// Return timestamps as ISO strings and bigints as numbers (seq stays well under 2^53).
pg.types.setTypeParser(20, (v) => Number(v));             // int8
pg.types.setTypeParser(1184, (v) => new Date(v).toISOString()); // timestamptz

const MIGRATIONS_DIR = path.join(__dirname, '..', 'migrations');

// In-flight encryption to Postgres. TLS settings come from OBS_DB_SSLMODE / OBS_DB_SSL_CA_FILE, never from the URL,
// so one place decides it. verify-full checks the CA and the hostname; TLS 1.3 is the minimum either way.
function sslOptions(cfg) {
  const mode = cfg.dbSslMode || 'require';
  if (mode === 'disable') return false;
  if (mode === 'require') return { rejectUnauthorized: false, minVersion: 'TLSv1.3' };
  const ca = cfg.dbSslCaFile ? fs.readFileSync(cfg.dbSslCaFile, 'utf8') : undefined;
  return { rejectUnauthorized: true, ca, minVersion: 'TLSv1.3' };
}
function stripSslParams(url) {
  try { const u = new URL(url); for (const k of ['sslmode', 'ssl', 'sslrootcert', 'sslcert', 'sslkey']) u.searchParams.delete(k); return u.toString(); } catch (_) { return url; }
}

async function openDb(cfg) {
  const pool = new pg.Pool({ connectionString: stripSslParams(cfg.databaseUrl), max: cfg.dbPoolMax || 10, ssl: sslOptions(cfg) });
  const wrap = (q) => ({
    all: async (sql, p = []) => (await q.query(sql, p)).rows,
    get: async (sql, p = []) => (await q.query(sql, p)).rows[0],
    run: async (sql, p = []) => ({ changes: (await q.query(sql, p)).rowCount }),
  });
  const db = {
    pool,
    ...wrap(pool),
    async tx(fn) {
      const c = await pool.connect();
      try { await c.query('BEGIN'); const r = await fn(wrap(c)); await c.query('COMMIT'); return r; }
      catch (e) { try { await c.query('ROLLBACK'); } catch (_) {} throw e; }
      finally { c.release(); }
    },
    async ping() { await pool.query('SELECT 1'); return true; },
    async close() { await pool.end(); },
  };
  await migrate(db);
  return db;
}

// Numbered SQL files in migrations/ run once each, in order, inside a transaction, guarded by an advisory lock
// so two server instances starting together don't race.
async function migrate(db) {
  const files = fs.readdirSync(MIGRATIONS_DIR).filter((f) => /^\d+_.*\.sql$/.test(f)).sort();
  const c = await db.pool.connect();
  try {
    await c.query('SELECT pg_advisory_lock(727001)');
    await c.query('CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())');
    const done = new Set((await c.query('SELECT version FROM schema_migrations')).rows.map((r) => r.version));
    for (const f of files) {
      if (done.has(f)) continue;
      await c.query('BEGIN');
      try { await c.query(fs.readFileSync(path.join(MIGRATIONS_DIR, f), 'utf8')); await c.query('INSERT INTO schema_migrations (version) VALUES ($1)', [f]); await c.query('COMMIT'); }
      catch (e) { await c.query('ROLLBACK'); throw new Error(`migration ${f} failed: ${e.message}`); }
    }
  } finally { try { await c.query('SELECT pg_advisory_unlock(727001)'); } catch (_) {} c.release(); }
}
module.exports = { openDb, migrate, sslOptions, stripSslParams };
