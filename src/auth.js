'use strict';
// Admin authentication for the web UI and admin API.
//   SSO: OpenID Connect authorization-code flow with PKCE (Google Workspace, Microsoft Entra ID, Okta, any OIDC provider).
//   Break-glass: local login with OBS_ADMIN_TOKEN (can be turned off with OBS_LOCAL_ADMIN_LOGIN=false once SSO works).
//   Automation: "Authorization: Bearer <OBS_ADMIN_TOKEN>" on /api/* calls.
// Roles: admin (everything, manages keys and settings), auditor (read everything incl. conversation text, verify, export),
//        security (events, access logs, model changes, kill switch ops and the admin log; conversation text is hidden).
const crypto = require('crypto');
const { sha256 } = require('./integrity');
const { httpErr } = require('./store');

const b64u = (b) => Buffer.from(b).toString('base64url');
const safeEq = (a, b) => { const x = Buffer.from(sha256(String(a))); const y = Buffer.from(sha256(String(b))); return crypto.timingSafeEqual(x, y); };

function parseCookies(h) { const o = {}; for (const p of String(h || '').split(';')) { const i = p.indexOf('='); if (i > 0) o[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); } return o; }

function createAuth(db, cfg, { fetchImpl = fetch, users = null } = {}) {
  let secret = null;   // HMAC secret for the short-lived OIDC state cookie, kept in the DB so restarts and replicas agree
  async function getSecret() {
    if (secret) return secret;
    const r = await db.get("SELECT value FROM settings WHERE key = 'cookie_secret'");
    if (r) return (secret = Buffer.from(r.value, 'base64'));
    const s = crypto.randomBytes(32).toString('base64');
    await db.run("INSERT INTO settings (key, value) VALUES ('cookie_secret', to_jsonb($1::text)) ON CONFLICT (key) DO NOTHING", [s]);
    const again = await db.get("SELECT value FROM settings WHERE key = 'cookie_secret'");
    return (secret = Buffer.from(again.value, 'base64'));
  }
  const sign = async (obj) => { const body = b64u(JSON.stringify(obj)); const mac = crypto.createHmac('sha256', await getSecret()).update(body).digest('base64url'); return body + '.' + mac; };
  const unsign = async (tok) => {
    const [body, mac] = String(tok || '').split('.'); if (!body || !mac) return null;
    const want = crypto.createHmac('sha256', await getSecret()).update(body).digest('base64url');
    if (want.length !== mac.length || !crypto.timingSafeEqual(Buffer.from(want), Buffer.from(mac))) return null;
    try { const o = JSON.parse(Buffer.from(body, 'base64url').toString()); return o.exp > Date.now() ? o : null; } catch (_) { return null; }
  };

  const secure = (req) => cfg.publicUrl.startsWith('https://') || !!req.socket.encrypted;
  const cookie = (req, name, value, maxAgeSec) => `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSec}${secure(req) ? '; Secure' : ''}`;

  async function newSession(req, res, { subject, name, role, method, ip }) {
    const raw = crypto.randomBytes(32).toString('base64url');
    await db.run('INSERT INTO admin_sessions (id, subject, name, role, method, ip, expires_at) VALUES ($1,$2,$3,$4,$5,$6, now() + ($7 || \' hours\')::interval)', [sha256(raw), subject, name || null, role, method, ip, String(cfg.sessionHours)]);
    addCookie(res, cookie(req, 'gtobs_session', raw, cfg.sessionHours * 3600));
  }

  // Who is calling? Returns { subject, role, method } or null.
  async function actor(req, ip) {
    const h = req.headers.authorization || '';
    if (h.startsWith('Bearer ') && cfg.adminToken) {
      if (safeEq(h.slice(7).trim(), cfg.adminToken)) return { subject: 'admin-token', role: 'admin', method: 'token', ip };
      return null;
    }
    const raw = parseCookies(req.headers.cookie).gtobs_session; if (!raw) return null;
    const s = await db.get('SELECT subject, name, role, method FROM admin_sessions WHERE id = $1 AND expires_at > now()', [sha256(raw)]);
    return s ? { ...s, ip } : null;
  }
  async function logout(req, res) {
    const raw = parseCookies(req.headers.cookie).gtobs_session;
    if (raw) await db.run('DELETE FROM admin_sessions WHERE id = $1', [sha256(raw)]);
    addCookie(res, cookie(req, 'gtobs_session', '', 0));
  }
  // Email + password (accounts created in the web console), or the break-glass admin token.
  async function passwordLogin(req, res, email, password, ip) {
    if (!users) throw httpErr(404, 'password sign-in is not available');
    const u = await users.login(email, password);
    const who = { subject: u.email, name: u.name, role: u.role, method: 'password', ip };
    await newSession(req, res, who);
    return { ...who, mustChange: u.must_change };
  }
  async function localLogin(req, res, token, ip) {
    if (!cfg.localAdminLogin) throw httpErr(403, 'local admin login is turned off; use single sign-on');
    if (!cfg.adminToken) throw httpErr(503, 'OBS_ADMIN_TOKEN is not set on the server');
    if (!token || !safeEq(token, cfg.adminToken)) { await sleep(400); throw httpErr(401, 'wrong admin token'); }
    const who = { subject: 'local-admin', name: 'Local admin', role: 'admin', method: 'local', ip };
    await newSession(req, res, who);
    return who;
  }

  // ---------- OIDC ----------
  let discovery = null; let jwks = null; let jwksAt = 0;
  const oidcOn = () => !!(cfg.oidc.issuer && cfg.oidc.clientId);
  async function disco() {
    if (discovery) return discovery;
    const r = await fetchImpl(cfg.oidc.issuer + '/.well-known/openid-configuration');
    if (!r.ok) throw new Error('OIDC discovery failed: HTTP ' + r.status);
    discovery = await r.json(); return discovery;
  }
  async function keyFor(kid) {
    if (!jwks || Date.now() - jwksAt > 3600e3 || !jwks.keys.find((k) => k.kid === kid)) { const r = await fetchImpl((await disco()).jwks_uri); jwks = await r.json(); jwksAt = Date.now(); }
    const jwk = jwks.keys.find((k) => k.kid === kid) || (jwks.keys.length === 1 ? jwks.keys[0] : null);
    if (!jwk) throw new Error('OIDC signing key not found');
    return crypto.createPublicKey({ key: jwk, format: 'jwk' });
  }
  async function verifyIdToken(idToken, nonce) {
    const [h, p, s] = String(idToken).split('.'); if (!s) throw new Error('malformed id_token');
    const header = JSON.parse(Buffer.from(h, 'base64url')); const claims = JSON.parse(Buffer.from(p, 'base64url'));
    const algs = { RS256: 'sha256', RS384: 'sha384', RS512: 'sha512', ES256: 'sha256', ES384: 'sha384', PS256: 'sha256' };
    if (!algs[header.alg]) throw new Error('unsupported id_token alg ' + header.alg);
    const key = await keyFor(header.kid);
    const opts = header.alg.startsWith('ES') ? { key, dsaEncoding: 'ieee-p1363' } : header.alg.startsWith('PS') ? { key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING } : key;
    if (!crypto.verify(algs[header.alg], Buffer.from(h + '.' + p), opts, Buffer.from(s, 'base64url'))) throw new Error('id_token signature is not valid');
    const d = await disco(); const now = Date.now() / 1000;
    // Entra "common" style issuers contain {tenantid}; accept the tenant the token names.
    const iss = String(d.issuer).replace('{tenantid}', claims.tid || '');
    if (claims.iss !== iss) throw new Error('id_token issuer mismatch');
    const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!aud.includes(cfg.oidc.clientId)) throw new Error('id_token audience mismatch');
    if (!(claims.exp > now - 60)) throw new Error('id_token expired');
    if (claims.nonce !== nonce) throw new Error('id_token nonce mismatch');
    return claims;
  }
  async function roleFor(email, claims) {
    const e = String(email || '').toLowerCase(); const dom = e.split('@')[1] || '';
    if (claims.email_verified === false) return null;
    if (users) { const u = await users.get(e); if (u) return u.pending ? 'pending' : u.disabled ? null : u.role; }   // set in the web console
    const auditors = cfg.oidc.auditorEmails || [];
    if ((cfg.oidc.securityEmails || []).includes(e)) return 'security';
    if (auditors.includes(e)) return 'auditor';
    if ((cfg.oidc.allowedEmails || []).includes(e)) return 'admin';
    if ((cfg.oidc.allowedDomains || []).includes(dom)) {
      // 0.6.3 "approval": the first sign-in only asks for access; an admin approves it and chooses the role
      if (cfg.oidc.domainRole === 'approval') { if (users) await users.requestAccess(e, claims.name); return 'pending'; }
      return cfg.oidc.domainRole || 'admin';
    }
    return null;
  }
  async function oidcStart(req, res) {
    if (!oidcOn()) throw httpErr(404, 'single sign-on is not configured');
    const d = await disco();
    const verifier = b64u(crypto.randomBytes(32)); const state = b64u(crypto.randomBytes(16)); const nonce = b64u(crypto.randomBytes(16));
    addCookie(res, cookie(req, 'gtobs_oidc', await sign({ state, nonce, verifier, exp: Date.now() + 10 * 60e3 }), 600));
    const u = new URL(d.authorization_endpoint);
    u.search = new URLSearchParams({ response_type: 'code', client_id: cfg.oidc.clientId, redirect_uri: cfg.publicUrl + '/auth/oidc/callback', scope: cfg.oidc.scopes, state, nonce,
      code_challenge: b64u(crypto.createHash('sha256').update(verifier).digest()), code_challenge_method: 'S256', prompt: 'select_account' }).toString();
    return u.toString();
  }
  async function oidcCallback(req, res, query, ip) {
    if (!oidcOn()) throw httpErr(404, 'single sign-on is not configured');
    if (query.error) throw httpErr(401, 'sign-in was cancelled or refused: ' + String(query.error_description || query.error).slice(0, 200));
    const st = await unsign(parseCookies(req.headers.cookie).gtobs_oidc);
    if (!st || !query.state || st.state !== query.state) throw httpErr(400, 'sign-in expired or state mismatch; please try again');
    const d = await disco();
    const body = new URLSearchParams({ grant_type: 'authorization_code', code: String(query.code || ''), redirect_uri: cfg.publicUrl + '/auth/oidc/callback', client_id: cfg.oidc.clientId, code_verifier: st.verifier });
    const headers = { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' };
    if (cfg.oidc.clientSecret) headers.authorization = 'Basic ' + Buffer.from(encodeURIComponent(cfg.oidc.clientId) + ':' + encodeURIComponent(cfg.oidc.clientSecret)).toString('base64');
    const r = await fetchImpl(d.token_endpoint, { method: 'POST', headers, body });
    const tok = await r.json().catch(() => ({}));
    if (!r.ok || !tok.id_token) throw httpErr(401, 'the identity provider did not return an ID token');
    const claims = await verifyIdToken(tok.id_token, st.nonce);
    const email = claims.email || claims.preferred_username || claims.upn;
    const role = await roleFor(email, claims);
    if (role === 'pending') throw httpErr(403, `Thank you. Your request to use this server (${String(email).toLowerCase()}) has been sent to the administrator. You can sign in as soon as they approve it.`);
    if (!role) throw httpErr(403, `${email || 'this account'} is not allowed to use this server. Ask an admin to add your email or domain.`);
    const who = { subject: String(email).toLowerCase(), name: claims.name || null, role, method: 'oidc', ip };
    addCookie(res, cookie(req, 'gtobs_oidc', '', 0));
    await newSession(req, res, who);
    return who;
  }
  const reset = () => { discovery = null; jwks = null; jwksAt = 0; };
  return { actor, localLogin, passwordLogin, reset, logout, oidcOn, oidcStart, oidcCallback, verifyIdToken, roleFor, parseCookies };
}
function addCookie(res, c) { const cur = res.getHeader('Set-Cookie'); res.setHeader('Set-Cookie', cur ? [].concat(cur, c) : c); }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
module.exports = { createAuth, parseCookies };
