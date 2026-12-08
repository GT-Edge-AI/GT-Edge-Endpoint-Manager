'use strict';
// 0.6.7 (Tom, Dec 8 12:49 AM): Postgres connector for BI and reporting tools (docs/POSTGRES_CONNECTOR.md).
//  - Off until an administrator turns it on. Nothing listens outside the server until the installer option publishes the
//    database port (TLS 1.3 only, SCRAM-SHA-256 passwords, optional source-IP allow list in pg_hba.conf).
//  - The console creates named read-only roles. Each role is a member of one group role that has USAGE on the "reporting"
//    schema and SELECT on its curated views, nothing else: no table, no auth or secret data, no write, no create.
//  - The password is generated here and sent to PostgreSQL only as a SCRAM-SHA-256 verifier, so the plain password never
//    reaches the database or its logs. The connection string is shown once and never stored; rotate makes a new one.
//  - Every change is written to the audit log (never the password).
const crypto = require('crypto');
const { httpErr } = require('./store');

const GROUP = 'gtem_reporting';
const PREFIX = 'gtem_ro_';
const VIEWS = ['records', 'conversations', 'events', 'web_activity', 'metrics', 'logs', 'admin_audit', 'hosts', 'host_ip_history'];
const qi = (s) => '"' + String(s).replace(/"/g, '""') + '"';
const ql = (s) => "'" + String(s).replace(/'/g, "''") + "'";

// SCRAM-SHA-256 verifier (RFC 5802 / RFC 7677), the format PostgreSQL stores: SCRAM-SHA-256$<iter>:<salt>$<StoredKey>:<ServerKey>
function scramVerifier(password, { iterations = 4096, salt = crypto.randomBytes(16) } = {}) {
  const salted = crypto.pbkdf2Sync(Buffer.from(password.normalize('NFKC'), 'utf8'), salt, iterations, 32, 'sha256');
  const hmac = (k, m) => crypto.createHmac('sha256', k).update(m).digest();
  const stored = crypto.createHash('sha256').update(hmac(salted, 'Client Key')).digest();
  return `SCRAM-SHA-256$${iterations}:${salt.toString('base64')}$${stored.toString('base64')}:${hmac(salted, 'Server Key').toString('base64')}`;
}
const genPassword = () => crypto.randomBytes(24).toString('base64url');

function createPgConnector({ cfg, db, store }) {
  const SETTING = 'pgConnector';
  async function settings() { const r = await db.get('SELECT value FROM settings WHERE key = $1', [SETTING]); return { enabled: false, ...(r ? r.value : {}) }; }
  async function saveSettings(v) { await db.run('INSERT INTO settings (key, value) VALUES ($1, $2::jsonb) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value', [SETTING, JSON.stringify(v)]); }
  const dbName = async () => (await db.get('SELECT current_database() AS d')).d;
  const exposed = () => ({ host: cfg.pgConnectorHost || null, port: cfg.pgConnectorPort || null, allowList: cfg.pgConnectorAllow || null });
  async function canManageRoles() { const r = await db.get('SELECT rolsuper OR rolcreaterole AS ok FROM pg_roles WHERE rolname = current_user'); return !!(r && r.ok); }

  async function ensureGroup() {
    const d = await dbName();
    const g = await db.get('SELECT 1 AS x FROM pg_roles WHERE rolname = $1', [GROUP]);
    if (!g) await db.run(`CREATE ROLE ${qi(GROUP)} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`);
    await db.run(`GRANT CONNECT ON DATABASE ${qi(d)} TO ${qi(GROUP)}`);
    await db.run(`REVOKE ALL ON SCHEMA public FROM ${qi(GROUP)}`);
    await db.run(`GRANT USAGE ON SCHEMA reporting TO ${qi(GROUP)}`);
    for (const v of VIEWS) await db.run(`GRANT SELECT ON reporting.${qi(v)} TO ${qi(GROUP)}`);
  }
  async function connString(role, password) {
    const e = exposed(); const d = await dbName();
    const host = e.host || (() => { try { return new URL(cfg.publicUrl).hostname; } catch (_) { return 'your-server'; } })();
    return `postgresql://${encodeURIComponent(role)}:${encodeURIComponent(password)}@${host}:${e.port || 5432}/${encodeURIComponent(d)}?sslmode=verify-full`;
  }
  async function view() {
    const s = await settings();
    const roles = await db.all(`SELECT c.role_name, c.label, c.created_at, c.created_by, c.rotated_at, c.rotated_by, c.revoked_at, c.revoked_by, (r.rolname IS NOT NULL) AS exists_in_db, r.rolcanlogin AS can_login
      FROM pg_connector_roles c LEFT JOIN pg_roles r ON r.rolname = c.role_name ORDER BY c.revoked_at IS NOT NULL, c.created_at DESC`);
    return { enabled: !!s.enabled, enabledAt: s.enabledAt || null, enabledBy: s.enabledBy || null, exposed: exposed(), canManageRoles: await canManageRoles(), views: VIEWS.map((v) => 'reporting.' + v), group: GROUP, roles };
  }
  async function setEnabled(on, actor) {
    const s = await settings(); on = on === true;
    if (on && !(await canManageRoles())) throw httpErr(409, 'the database user of this server cannot create roles (it needs CREATEROLE), so the Postgres connector cannot be used here');
    if (on) await ensureGroup();
    // turning it off stops every connector role from signing in at once; turning it on again restores the ones not revoked
    for (const r of await db.all('SELECT role_name FROM pg_connector_roles WHERE revoked_at IS NULL')) {
      if (await db.get('SELECT 1 AS x FROM pg_roles WHERE rolname = $1', [r.role_name])) await db.run(`ALTER ROLE ${qi(r.role_name)} ${on ? 'LOGIN' : 'NOLOGIN'}`);
      if (!on) await terminate(r.role_name);
    }
    await saveSettings({ ...s, enabled: on, enabledAt: new Date().toISOString(), enabledBy: actor.subject });
    if (on !== !!s.enabled) await store.audit(on ? 'pg_connector.enable' : 'pg_connector.disable', actor, { exposed: exposed() }, on ? 'Turned on the Postgres connector' : 'Turned off the Postgres connector (connector roles can no longer sign in)');
    return view();
  }
  async function terminate(role) { try { await db.run('SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = $1', [role]); } catch (_) { /* not allowed without superuser: the role is still locked */ } }
  async function createRole({ name, label } = {}, actor) {
    if (!(await settings()).enabled) throw httpErr(409, 'turn on the Postgres connector first');
    const n = String(name || '').trim().toLowerCase();
    if (!/^[a-z][a-z0-9_]{2,40}$/.test(n)) throw httpErr(400, 'the role name must be 3 to 41 characters: lower-case letters, digits and _, starting with a letter (for example powerbi_finance)');
    const role = PREFIX + n;
    if (await db.get('SELECT 1 AS x FROM pg_roles WHERE rolname = $1', [role]) || await db.get('SELECT 1 AS x FROM pg_connector_roles WHERE role_name = $1', [role])) throw httpErr(409, `a role named ${role} already exists`);
    await ensureGroup();
    const password = genPassword();
    await db.run(`CREATE ROLE ${qi(role)} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT CONNECTION LIMIT 10 PASSWORD ${ql(scramVerifier(password))} IN ROLE ${qi(GROUP)}`);
    await db.run(`ALTER ROLE ${qi(role)} SET default_transaction_read_only = on`);
    await db.run(`ALTER ROLE ${qi(role)} SET statement_timeout = '120s'`);
    await db.run(`ALTER ROLE ${qi(role)} SET search_path = reporting`);
    await db.run('INSERT INTO pg_connector_roles (role_name, label, created_by) VALUES ($1, $2, $3)', [role, String(label || n).slice(0, 120), actor.subject]);
    await store.audit('pg_connector.role_create', actor, { role, label: label || n, views: VIEWS }, `Created Postgres connector role ${role} (read-only, reporting views)`);
    return { role, connectionString: await connString(role, password), password, shownOnce: true, views: VIEWS.map((v) => 'reporting.' + v) };
  }
  async function rotate(role, actor) {
    const r = await db.get('SELECT * FROM pg_connector_roles WHERE role_name = $1 AND revoked_at IS NULL', [role]); if (!r) throw httpErr(404, 'no such active connector role');
    if (!(await settings()).enabled) throw httpErr(409, 'turn on the Postgres connector first');
    const password = genPassword();
    await db.run(`ALTER ROLE ${qi(role)} PASSWORD ${ql(scramVerifier(password))}`); await terminate(role);
    await db.run('UPDATE pg_connector_roles SET rotated_at = now(), rotated_by = $2 WHERE role_name = $1', [role, actor.subject]);
    await store.audit('pg_connector.role_rotate', actor, { role }, `Rotated the password of Postgres connector role ${role}; open sessions were closed`);
    return { role, connectionString: await connString(role, password), password, shownOnce: true };
  }
  async function revoke(role, actor) {
    const r = await db.get('SELECT * FROM pg_connector_roles WHERE role_name = $1 AND revoked_at IS NULL', [role]); if (!r) throw httpErr(404, 'no such active connector role');
    if (await db.get('SELECT 1 AS x FROM pg_roles WHERE rolname = $1', [role])) {
      await db.run(`ALTER ROLE ${qi(role)} NOLOGIN`); await terminate(role);
      await db.run(`DROP OWNED BY ${qi(role)}`); await db.run(`DROP ROLE ${qi(role)}`);
    }
    await db.run('UPDATE pg_connector_roles SET revoked_at = now(), revoked_by = $2 WHERE role_name = $1', [role, actor.subject]);
    await store.audit('pg_connector.role_revoke', actor, { role }, `Revoked Postgres connector role ${role} (removed from the database)`);
    return view();
  }
  return { view, setEnabled, createRole, rotate, revoke, VIEWS, GROUP };
}
module.exports = { createPgConnector, scramVerifier, VIEWS, GROUP, PREFIX };
