'use strict';
// People who may use the web console, managed by administrators in the console.
// Local accounts sign in with email and password (scrypt hashes; temporary passwords are shown once and must be
// changed at first sign-in; 5 failed attempts lock the account for 15 minutes). Single sign-on users are matched by
// email and receive the role set here.
const crypto = require('crypto');
const { httpErr } = require('./store');

const ROLES = ['admin', 'auditor', 'security'];
const N = 16384; const R = 8; const PAR = 1;
const scrypt = (pw, salt) => new Promise((res, rej) => crypto.scrypt(pw, salt, 64, { N, r: R, p: PAR, maxmem: 64 * 1024 * 1024 }, (e, k) => (e ? rej(e) : res(k))));
async function hashPassword(pw) { const salt = crypto.randomBytes(16); return `scrypt$${N}$${R}$${PAR}$${salt.toString('base64')}$${(await scrypt(pw, salt)).toString('base64')}`; }
async function checkPassword(pw, stored) {
  const [alg, , , , salt, hash] = String(stored || '').split('$'); if (alg !== 'scrypt') return false;
  const got = await scrypt(String(pw), Buffer.from(salt, 'base64')); const want = Buffer.from(hash, 'base64');
  return got.length === want.length && crypto.timingSafeEqual(got, want);
}
const tempPassword = () => crypto.randomBytes(18).toString('base64url');   // 24 characters (0.6.2; was 16)
const normEmail = (e) => String(e || '').trim().toLowerCase();
function checkStrength(pw) { if (typeof pw !== 'string' || pw.length < 12) throw httpErr(400, 'the password must be at least 12 characters'); if (pw.length > 200) throw httpErr(400, 'the password is too long'); }

function createUsers({ db, store }) {
  const pub = (u) => ({ email: u.email, name: u.name, role: u.role, local: !!u.password_hash, mustChange: u.must_change, disabled: u.disabled, pending: !!u.pending, createdAt: u.created_at, createdBy: u.created_by, lastLoginAt: u.last_login_at, locked: !!(u.locked_until && new Date(u.locked_until) > new Date()) });
  async function list() { return (await db.all('SELECT * FROM users ORDER BY email')).map(pub); }
  async function get(email) { return db.get('SELECT * FROM users WHERE email = $1', [normEmail(email)]); }
  async function create({ email, name, role, password, sso, mustChange: forceChange }, actor) {
    const e = normEmail(email);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)) throw httpErr(400, 'enter a valid email address');
    if (!ROLES.includes(role)) throw httpErr(400, 'role must be admin, auditor or security');
    if (await get(e)) throw httpErr(409, 'a user with this email already exists');
    let temp = null; let hash = null; let mustChange = false;
    if (!sso) { if (password) { checkStrength(password); hash = await hashPassword(password); mustChange = !!forceChange; } else { temp = tempPassword(); hash = await hashPassword(temp); mustChange = true; } }
    await db.run('INSERT INTO users (email, name, role, password_hash, must_change, created_by) VALUES ($1,$2,$3,$4,$5,$6)', [e, name ? String(name).slice(0, 120) : null, role, hash, mustChange, actor.subject]);
    await store.audit('user.create', actor, { email: e, role, signIn: sso ? 'single sign-on' : 'password' }, `Added user ${e} (${role}${sso ? ', single sign-on' : ''})`);
    return { user: pub(await get(e)), temporaryPassword: temp };
  }
  async function update(email, patch, actor) {
    const u = await get(email); if (!u) throw httpErr(404, 'no such user');
    const next = {};
    if (patch.role !== undefined) { if (!ROLES.includes(patch.role)) throw httpErr(400, 'role must be admin, auditor or security'); next.role = patch.role; }
    if (patch.disabled !== undefined) next.disabled = !!patch.disabled;
    if (u.pending && patch.disabled === false) next.pending = false;   // approving a single sign-on request
    if (patch.name !== undefined) next.name = patch.name ? String(patch.name).slice(0, 120) : null;
    if (u.email === actor.subject && (next.disabled || (next.role && next.role !== 'admin'))) throw httpErr(400, 'you cannot disable your own account or remove your own admin role');
    const sets = Object.keys(next); if (!sets.length) return pub(u);
    await db.run(`UPDATE users SET ${sets.map((k, i) => `${k} = $${i + 2}`).join(', ')} WHERE email = $1`, [u.email, ...sets.map((k) => next[k])]);
    // sessions follow the change at once
    if (next.disabled) await db.run('DELETE FROM admin_sessions WHERE subject = $1', [u.email]);
    else if (next.role) await db.run('UPDATE admin_sessions SET role = $2 WHERE subject = $1', [u.email, next.role]);
    await store.audit('user.update', actor, { email: u.email, from: { role: u.role, disabled: u.disabled }, to: next }, `Changed user ${u.email}: ${Object.entries(next).map(([k, v]) => `${k} ${v}`).join(', ')}`);
    return pub(await get(u.email));
  }
  async function resetPassword(email, actor) {
    const u = await get(email); if (!u) throw httpErr(404, 'no such user');
    const temp = tempPassword();
    await db.run('UPDATE users SET password_hash = $2, must_change = true, failed_logins = 0, locked_until = NULL WHERE email = $1', [u.email, await hashPassword(temp)]);
    await db.run('DELETE FROM admin_sessions WHERE subject = $1', [u.email]);
    await store.audit('user.password_reset', actor, { email: u.email }, `Reset the password of ${u.email}`);
    return { temporaryPassword: temp };
  }
  // Returns the user on success; throws 401 otherwise (same message for unknown user and wrong password).
  async function login(email, password) {
    const u = await get(email);
    if (u && u.locked_until && new Date(u.locked_until) > new Date()) throw httpErr(429, 'too many failed sign-ins; try again in 15 minutes or ask an admin to reset your password');
    if (!u || u.disabled || !u.password_hash || !(await checkPassword(password, u.password_hash))) {
      if (u) await db.run("UPDATE users SET failed_logins = failed_logins + 1, locked_until = CASE WHEN failed_logins + 1 >= 5 THEN now() + interval '15 minutes' ELSE locked_until END WHERE email = $1", [u.email]);
      await new Promise((r) => setTimeout(r, 300));
      throw httpErr(401, 'wrong email or password');
    }
    await db.run('UPDATE users SET failed_logins = 0, locked_until = NULL, last_login_at = now() WHERE email = $1', [u.email]);
    return u;
  }
  async function changePassword(email, current, next, actor) {
    const u = await get(email); if (!u || !u.password_hash) throw httpErr(400, 'this account signs in with single sign-on');
    if (!(await checkPassword(current, u.password_hash))) throw httpErr(401, 'the current password is not correct');
    checkStrength(next); if (next === current) throw httpErr(400, 'choose a new password');
    await db.run('UPDATE users SET password_hash = $2, must_change = false WHERE email = $1', [u.email, await hashPassword(next)]);
    await store.audit('user.password_change', actor, { email: u.email }, `${u.email} changed their password`);
    return { ok: true };
  }
  // A person from an allowed single sign-on domain asks for access (0.6.3): added once as a pending, disabled request.
  async function requestAccess(email, name) {
    const e = normEmail(email); if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)) return;
    const r = await db.get("INSERT INTO users (email, name, role, password_hash, must_change, disabled, pending, created_by) VALUES ($1,$2,'auditor',NULL,false,true,true,'single sign-on request') ON CONFLICT (email) DO NOTHING RETURNING email", [e, name ? String(name).slice(0, 120) : null]);
    if (r) await store.audit('user.sso_request', { subject: e, method: 'oidc', role: 'none' }, { email: e }, `${e} asked for access with single sign-on (waiting for an admin)`);
  }
  async function roleFor(email) { const u = await get(email); return u && !u.disabled ? u : null; }
  return { list, get, create, update, resetPassword, login, changePassword, roleFor, requestAccess };
}
module.exports = { createUsers, hashPassword, checkPassword };
