'use strict';
const { PRODUCT, PRODUCT_ID } = require('./product');
// HTTP layer: routing, body parsing, auth checks, HTTPS/TLS 1.3 enforcement, rate limiting, static web UI.
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const { httpErr } = require('./store');
const pkg = require('../package.json');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon' };

const isLoopback = (a) => a === '127.0.0.1' || a === '::1' || a === '::ffff:127.0.0.1';
const isPrivate = (a) => isLoopback(a) || /^(::ffff:)?(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(a) || /^f[cd]/i.test(a);

function createApp({ cfg, db, store, auth, backups, lake = null, vault = null, users = null, runtime = null, cipher = null, forwarding = null, desktopConfigs = null, deployment = null, profiles = null, integrity = null, pgConnector = null, configPush = null, logChat = null, contentConfigs = null, log = () => {} }) {
  const started = Date.now();
  const buckets = new Map();   // per-key rate limit: { count, windowStart }

  const clientIp = (req) => {
    const peer = req.socket.remoteAddress || '';
    if (cfg.trustProxy && isPrivate(peer)) {
      const cf = req.headers['cf-connecting-ip']; if (cf) return String(cf).slice(0, 64);
      const xff = req.headers['x-forwarded-for']; if (xff) return String(xff).split(',')[0].trim().slice(0, 64);
    }
    return peer;
  };
  // TLS: direct TLS (Node only accepts TLS 1.3, see server.js) or a trusted local proxy that terminated TLS (Cloudflare Tunnel).
  const isHttps = (req) => {
    if (req.socket.encrypted) return true;
    const peer = req.socket.remoteAddress || '';
    if (cfg.trustProxy && isPrivate(peer)) { const p = String(req.headers['x-forwarded-proto'] || '').toLowerCase(); if (p === 'https') return true; try { if (JSON.parse(req.headers['cf-visitor'] || '{}').scheme === 'https') return true; } catch (_) {} }
    return false;
  };
  const tlsOk = (req) => !cfg.requireHttps || isHttps(req) || (isLoopback(req.socket.remoteAddress || '') && !req.headers['x-forwarded-for']);

  function send(res, status, obj, headers = {}) {
    const body = typeof obj === 'string' || Buffer.isBuffer(obj) ? obj : JSON.stringify(obj);
    res.writeHead(status, { 'content-type': typeof obj === 'string' && !headers['content-type'] ? 'text/plain; charset=utf-8' : 'application/json; charset=utf-8', ...headers });
    res.end(body);
  }
  function readBody(req) {
    return new Promise((resolve, reject) => {
      let size = 0; const chunks = [];
      let stream = req;
      const encd = String(req.headers['content-encoding'] || '').toLowerCase();
      if (encd === 'gzip') stream = req.pipe(zlib.createGunzip()); else if (encd && encd !== 'identity') return reject(httpErr(415, 'only gzip content-encoding is supported'));
      stream.on('data', (c) => { size += c.length; if (size > cfg.maxBodyBytes) { reject(httpErr(413, `request body is larger than ${cfg.maxBodyBytes} bytes`)); req.destroy(); } else chunks.push(c); });
      stream.on('end', () => { if (!chunks.length) return resolve({}); try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); } catch (_) { reject(httpErr(400, 'body is not valid JSON')); } });
      stream.on('error', () => reject(httpErr(400, 'could not read request body')));
    });
  }
  function rateLimit(keyId) {
    const now = Date.now(); const b = buckets.get(keyId) || { count: 0, start: now };
    if (now - b.start > 60e3) { b.count = 0; b.start = now; }
    b.count++; buckets.set(keyId, b);
    if (b.count > cfg.rateLimitPerMin) { const e = httpErr(429, 'too many requests for this API key; slow down and retry'); e.retryAfter = Math.max(1, Math.ceil((b.start + 60e3 - now) / 1000)); throw e; }
  }
  async function deviceKey(req) {
    const h = req.headers.authorization || '';
    const k = h.startsWith('Bearer ') ? h.slice(7).trim() : String(req.headers['x-api-key'] || '');
    const key = await store.findKey(k);
    if (!key) throw httpErr(401, 'missing, unknown or revoked API key');
    rateLimit(key.id);
    return key;
  }
  // role: 'any' (admin, auditor, security), 'content' (admin or auditor: may read conversation text and export), 'admin'
  async function need(req, role = 'any') {
    const who = await auth.actor(req, clientIp(req));
    if (!who) throw httpErr(401, 'sign in required');
    if (who.method === 'password' && users) { const u = await users.get(who.subject); if (!u || u.disabled) throw httpErr(401, 'sign in required'); if (u.must_change) throw httpErr(403, 'please choose a new password first'); }
    if (role === 'admin' && who.role !== 'admin') throw httpErr(403, 'this needs the admin role (you are signed in as ' + who.role + ')');
    if (role === 'content' && !store.canSeeContent(who.role)) throw httpErr(403, 'this needs the auditor or admin role (you are signed in as ' + who.role + ')');
    return who;
  }
  // Reading conversation text is itself an audited action.
  async function auditRead(who, what, q, turns) {
    const shown = turns.filter((t) => t.type === 'conversation' && t.data && !t.data.contentHidden);
    if (!shown.length || !store.canSeeContent(who.role)) return;
    const ids = [...new Set(shown.map((t) => t.conversation_id))];
    await store.audit('conversation.read', who, { view: what, filters: Object.fromEntries(Object.entries(q || {}).filter(([k, v]) => v && k !== 'limit')), turns: shown.length, conversations: ids.slice(0, 25), moreConversations: Math.max(0, ids.length - 25) }, `${who.subject} read ${shown.length} conversation turn${shown.length === 1 ? '' : 's'}`);
  }
  function serveStatic(res, urlPath) {
    const rel = urlPath === '/' ? 'index.html' : urlPath.replace(/^\/+/, '');
    const file = path.join(PUBLIC_DIR, path.normalize(rel));
    if (!file.startsWith(PUBLIC_DIR) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) return false;
    res.writeHead(200, { 'content-type': MIME[path.extname(file)] || 'application/octet-stream', 'cache-control': 'no-cache' });
    fs.createReadStream(file).pipe(res); return true;
  }

  const routes = [];
  const on = (method, pattern, handler) => routes.push({ method, re: new RegExp('^' + pattern.replace(/:(\w+)/g, '(?<$1>[^/]+)') + '$'), handler });

  // ---- public ----
  // HTTPS certificate fingerprint (public information: anyone connecting sees the certificate) and the Desktop config
  // signing key id, so Desktop can show what it is trusting (0.6.3).
  async function certInfo() {
    const t = desktopConfigs ? desktopConfigs.tlsInfo() : null;
    return { tls_sha256: t ? t.sha256 : null, tls_subject: t ? t.subject : null, tls_expires: t ? t.expires : null, config_signing_key: desktopConfigs ? await desktopConfigs.signingKeyId() : null };
  }
  const enrollFails = new Map();
  on('POST', '/v1/enroll', async (req) => {
    if (!desktopConfigs) throw httpErr(404, 'not found');
    const ip = clientIp(req); const now = Date.now(); const f = enrollFails.get(ip) || { n: 0, start: now };
    if (now - f.start > 60e3) { f.n = 0; f.start = now; }
    if (f.n >= 10) throw httpErr(429, 'too many enrollment attempts; wait a minute and retry');
    try { return [200, await desktopConfigs.enroll(await readBody(req), ip)]; } catch (e) { if (e.status === 401 || e.status === 400) { f.n++; enrollFails.set(ip, f); } throw e; }
  });
  on('GET', '/healthz', async () => { let dbOk = false; try { dbOk = await db.ping(); } catch (_) {} return [dbOk ? 200 : 503, { ok: dbOk, db: dbOk ? 'up' : 'down', version: pkg.version, uptimeSec: Math.round((Date.now() - started) / 1000) }]; });
  on('GET', '/v1/info', async () => [200, { product: PRODUCT, productId: PRODUCT_ID, version: pkg.version, schema: 2, ingestUrl: cfg.publicUrl + '/v1/ingest', tls: 'TLS 1.3 required' , ...(await certInfo()), deployment: await publicDeployment(), integrity: integrity ? { state: integrity.publicState(), version: (integrity.status().last || {}).version || null, signer: (integrity.status().last || {}).signer || null } : null }]);
  // 0.6.4: the Deployment country lock (public: country and data mode only, never the host ID)
  async function publicDeployment() {
    if (!deployment) return null;
    try { const r = await deployment.get(); return r ? { locked: true, country: r.country, countryName: r.country_name, mode: r.mode, modeLabel: (require('./regions').BY_ID[r.mode] || {}).label, lockedAt: new Date(r.locked_at).toISOString(), hostBound: true, serverId: r.server_id, region: r.mode, isEu: r.mode === 'eu' } : { locked: false }; } catch (_) { return null; }
  }
  on('GET', '/api/deployment', async (req) => { await need(req); return [200, await deployment.status({ withLists: new URL(req.url, 'http://x').searchParams.get('lists') !== '0' })]; });
  on('POST', '/api/deployment/suggest', async (req) => { await need(req, 'admin'); return [200, await deployment.suggest(true)]; });
  on('POST', '/api/deployment/lock', async (req) => { const who = await need(req, 'admin'); return [201, await deployment.lock(await readBody(req), who)]; });
  // no way to change or remove the lock, by design (Tom, Dec 7 1:20 PM)
  for (const m of ['PUT', 'PATCH', 'DELETE']) on(m, '/api/deployment', async (req) => { await need(req, 'admin'); throw httpErr(409, 'the deployment country can never be changed; changing country means reinstalling with a fresh database'); });

  // ---- device (Desktop app) API ----
  // 0.6.6: a Desktop that was offline can flush a backlog of up to 1,000,000 items (500 batches of 2,000). Each batch is one transaction on the record chain, so at most
  // cfg.maxIngestInflight batches are worked on at once; the rest are told to come back (429 with Retry-After), which the Desktop back-off honours, instead of piling up in memory.
  let ingestInflight = 0;
  on('POST', '/v1/ingest', async (req) => { const key = await deviceKey(req);
    if (ingestInflight >= cfg.maxIngestInflight) { const e = httpErr(429, 'the server is busy writing other batches; retry shortly'); e.retryAfter = 2; throw e; }
    ingestInflight++; let body; let r;
    try { body = await readBody(req); r = await store.ingest(key, body, clientIp(req)); } finally { ingestInflight--; }
    // 0.6.5: every answer tells Desktop the server's integrity state (stop sending when "tampered") and its profile version
    r.serverIntegrity = integrity ? integrity.publicState() : 'unknown';
    if (profiles) { const p = await db.get('SELECT p.version FROM api_keys k JOIN endpoint_profiles p ON p.id = k.profile_id WHERE k.id = $1 AND p.archived_at IS NULL', [key.id]); r.profileVersion = p ? p.version : null; }
    if (desktopConfigs) { const lp = await desktopConfigs.periodForKey(key.id); if (lp) r.licensePeriod = lp; }   // 0.6.7.4
    return [r.rejected.length && !r.stored && !r.duplicates ? 400 : 200, r]; });
  // 0.6.5: Desktop pulls its signed endpoint profile on every sync (If-None-Match: the version it has)
  on('GET', '/v1/profile', async (req) => {
    const key = await deviceKey(req); const inm = String(req.headers['if-none-match'] || '').replace(/"/g, '') || null;
    // 0.6.7 config push (CONFIG_PUSH_CONTRACT.md): a managed host also gets its signed "push"; the ETag is then "<profile version>.<push version>"
    const p = configPush ? await configPush.forKey(key) : null;
    if (!p) {
      const r = await profiles.forKey(key, { ifVersion: inm });
      if (r.notModified) return [304, '', { etag: '"' + r.version + '"' }];
      const lp = desktopConfigs ? await desktopConfigs.periodForKey(key.id) : null;   // 0.6.7.4: the signed license period on every sync
      return [200, { profile: r.profile, version: r.version || null, serverIntegrity: r.integrity, ...(lp ? { licensePeriod: lp } : {}) }];
    }
    const r = await profiles.forKey(key, {}); const etag = `${r.version || 0}.${p.version}`;
    if (inm === etag) return [304, '', { etag: '"' + etag + '"' }];
    const lp = desktopConfigs ? await desktopConfigs.periodForKey(key.id) : null;
    return [200, { profile: r.profile, version: r.version || null, serverIntegrity: r.integrity, push: p.push, pushSignature: p.pushSignature, etag, ...(lp ? { licensePeriod: lp } : {}) }, { etag: '"' + etag + '"', 'cache-control': 'no-store' }];
  });
  on('POST', '/v1/host-key', async (req) => { const key = await deviceKey(req); if (!configPush) throw httpErr(404, 'not found'); return [200, await configPush.registerHostKey(key, await readBody(req), clientIp(req))]; });
  // 0.6.7.5: Content Configuration (docs/CONTENT_CONFIG.md). The Desktop holds GET /v1/content/stream open (server-sent events, its own
  // outbound connection) and is told the moment its content changes; GET /v1/content is the check-in fallback; POST /v1/content/ack reports.
  on('GET', '/v1/content/stream', async (req, res) => { const key = await deviceKey(req); if (!contentConfigs) throw httpErr(404, 'not found'); await contentConfigs.openStream(key, req, res); return null; });
  on('GET', '/v1/content', async (req) => {
    const key = await deviceKey(req); if (!contentConfigs) throw httpErr(404, 'not found');
    const inm = String(req.headers['if-none-match'] || '').replace(/"/g, '') || null;
    const r = await contentConfigs.forKey(key, { ifNoneMatch: inm, desktopVersion: String(req.headers['x-desktop-version'] || '') || null });
    if (r.notModified) return [304, '', { etag: '"' + r.etag + '"' }];
    return [200, r, { etag: '"' + r.etag + '"', 'cache-control': 'no-store' }];
  });
  on('POST', '/v1/content/ack', async (req) => { const key = await deviceKey(req); if (!contentConfigs) throw httpErr(404, 'not found'); return [200, await contentConfigs.ack(key, await readBody(req))]; });
  on('POST', '/v1/push/ack', async (req) => { const key = await deviceKey(req); if (!configPush) throw httpErr(404, 'not found'); return [200, await configPush.ack(key, await readBody(req))]; });
  on('GET', '/v1/ping', async (req) => { const key = await deviceKey(req); return [200, { ok: true, product: PRODUCT, productId: PRODUCT_ID, version: pkg.version, schema: 2, keyName: key.name, deviceId: key.device_id || null, serverTime: new Date().toISOString(), ...(desktopConfigs ? { licensePeriod: (await desktopConfigs.periodForKey(key.id)) || undefined } : {}) }]; });

  // ---- auth ----
  on('GET', '/auth/config', async (req) => {
    const who = await auth.actor(req, clientIp(req)); let mustChange = false; let setup = null;
    if (who && who.method === 'password' && users) { const u = await users.get(who.subject); mustChange = !!(u && u.must_change); }
    if (who && who.role === 'admin' && runtime) { const st = await runtime.setupState(); setup = { completed: st.completed }; }
    return [200, { product: PRODUCT, version: pkg.version, sso: auth.oidcOn() ? { name: cfg.oidc.providerName, url: '/auth/oidc/start' } : null, localLogin: cfg.localAdminLogin, passwordLogin: !!users, saml: false,
      user: who ? { subject: who.subject, name: who.name, role: who.role, method: who.method, mustChange } : null, setup }]; });
  on('POST', '/auth/login', async (req, res) => {
    const b = await readBody(req);
    if (b.email) {
      const who = await auth.passwordLogin(req, res, b.email, b.password, clientIp(req)).catch(async (e) => { await store.audit('login.failed', { subject: String(b.email).toLowerCase().slice(0, 200), method: 'password', ip: clientIp(req) }, { reason: e.status === 429 ? 'locked' : 'wrong email or password' }, 'Failed sign-in'); throw e; });
      await store.audit('login', who, { method: 'password' }, `${who.subject} signed in`); return [200, { ok: true, user: { subject: who.subject, role: who.role, mustChange: who.mustChange } }];
    }
    const who = await auth.localLogin(req, res, b.token, clientIp(req)).catch(async (e) => { await store.audit('login.failed', { subject: 'local-admin', method: 'local', ip: clientIp(req) }, {}, 'Failed local admin sign-in'); throw e; }); await store.audit('login', who, {}, 'Local admin signed in'); return [200, { ok: true, user: { subject: who.subject, role: who.role } }]; });
  on('POST', '/auth/password', async (req) => { const who = await auth.actor(req, clientIp(req)); if (!who) throw httpErr(401, 'sign in required'); const b = await readBody(req); return [200, await users.changePassword(who.subject, b.current, b.password, who)]; });
  on('POST', '/auth/logout', async (req, res) => { const who = await auth.actor(req, clientIp(req)); await auth.logout(req, res); if (who) await store.audit('logout', who, {}, `${who.subject} signed out`); return [200, { ok: true }]; });
  on('GET', '/auth/oidc/start', async (req, res) => [302, '', { location: await auth.oidcStart(req, res) }]);
  on('GET', '/auth/oidc/callback', async (req, res, p, q) => {
    try { const who = await auth.oidcCallback(req, res, q, clientIp(req)); await store.audit('login', who, { method: 'oidc' }, `${who.subject} signed in with ${cfg.oidc.providerName}`); return [302, '', { location: '/' }]; }
    catch (e) { await store.audit('login.failed', { subject: 'oidc', method: 'oidc', ip: clientIp(req) }, { error: e.message }, 'Failed single sign-on'); return [e.status || 500, `<!doctype html><meta charset=utf-8><title>Sign-in problem</title><body style="font-family:system-ui;padding:40px"><h2>Sign-in did not work</h2><p>${escapeHtml(e.message)}</p><p><a href="/">Back</a></p>`, { 'content-type': 'text/html; charset=utf-8' }]; }
  });

  // ---- admin / auditor API ----
  on('GET', '/api/overview', async (req) => { await need(req); return [200, await store.overview()]; });
  on('GET', '/api/devices', async (req) => { await need(req); return [200, { devices: await store.devices() }]; });
  on('GET', '/api/devices/:id', async (req, res, p) => { await need(req); return [200, await store.device(decodeURIComponent(p.id))]; });
  on('GET', '/api/devices/:id/metrics/:name', async (req, res, p, q) => { await need(req); return [200, { points: await store.metricSeries(decodeURIComponent(p.id), decodeURIComponent(p.name), q.hours) }]; });
  on('GET', '/api/records', async (req, res, p, q) => { const who = await need(req); const r = await store.search(q, who.role); await auditRead(who, 'records', q, r.records); return [200, r]; });
  on('GET', '/api/conversations', async (req, res, p, q) => { const who = await need(req); const r = await store.conversations(q, who.role); await auditRead(who, 'conversations', q, r.turns); return [200, r]; });
  on('GET', '/api/conversations/:id', async (req, res, p) => { const who = await need(req); const r = await store.conversation(decodeURIComponent(p.id), who.role); await auditRead(who, 'conversation', { conversationId: p.id }, r.turns); return [200, r]; });
  on('GET', '/api/web-activity/facets', async (req) => { await need(req); return [200, await store.webFacets()]; });   // 0.6.7
  on('GET', '/api/metrics/traffic', async (req, res, p, q) => { await need(req); return [200, await store.traffic(q)]; });   // 0.6.7: counts only, every signed-in role
  on('GET', '/api/models', async (req) => { await need(req); return [200, await store.models()]; });
  on('GET', '/api/audit', async (req, res, p, q) => { const who = await need(req); return [200, await store.search({ ...q, type: 'admin' }, who.role)]; });
  on('GET', '/api/verify', async (req) => { const who = await need(req); const r = await store.verify();
    // When streaming is on, the archived part of the chain (in object storage) is verified too and must join the local part.
    if (lake && lake.configured()) { try { r.archive = await lake.verify(); } catch (e) { r.archive = { ok: false, error: 'archive could not be read: ' + e.message }; } if (!r.archive.ok) { r.ok = false; r.error = r.error || r.archive.error; r.seq = r.seq || r.archive.seq; } }
    await store.audit('verify', who, { ok: r.ok, checked: r.checked, archiveChecked: r.archive ? r.archive.checked || 0 : null, error: r.error || null, seq: r.seq || null }, r.ok ? `Integrity check passed (${r.checked} local records${r.archive ? `, ${r.archive.checked || 0} archived records` : ''})` : `Integrity check FAILED${r.seq ? ` at record ${r.seq}` : ''}`); return [200, r]; });
  on('GET', '/api/lake', async (req) => { await need(req, 'admin'); return [200, lake ? await lake.status() : { enabled: false, configured: false }]; });
  on('POST', '/api/lake/flush', async (req) => { const who = await need(req, 'admin'); if (!lake || !lake.configured()) throw httpErr(400, 'streaming to object storage is not enabled'); const r = await lake.flushOnce(); await store.audit('lake.flush', who, r, `Manual flush to object storage: ${r.records || 0} records`); return [200, r]; });
  on('GET', '/api/export', async (req, res, p, q) => { const who = await need(req, 'content'); const fmt = q.format === 'csv' ? 'csv' : 'json'; const r = await store.exportRecords(q, fmt, who);
    const name = `gt-edge-audit-${new Date().toISOString().replace(/[:.]/g, '-')}.${fmt}`;
    return [200, r.body, { 'content-type': r.contentType, 'content-disposition': `attachment; filename="${name}"`, 'x-content-sha256': r.manifest.recordsSha256, 'x-chain-head-seq': String(r.manifest.chainHead.seq), 'x-chain-head-hash': r.manifest.chainHead.hash }]; });
  on('GET', '/api/integrity', async (req) => { await need(req, 'admin'); return [200, integrity ? integrity.status() : { state: 'unknown' }]; });
  on('POST', '/api/integrity/check', async (req) => { await need(req, 'admin'); await integrity.run('manual'); return [200, integrity.status()]; });
  // 0.6.5: Endpoint profiles (admin)
  on('GET', '/api/profiles', async (req) => { await need(req, 'admin'); return [200, { profiles: await profiles.list() }]; });
  on('GET', '/api/profiles/catalog', async (req) => { await need(req, 'admin'); return [200, await profiles.catalog()]; });
  on('POST', '/api/profiles', async (req) => { const who = await need(req, 'admin'); return [201, await profiles.create(await readBody(req), who)]; });
  on('GET', '/api/profiles/:id', async (req, res, p) => { await need(req, 'admin'); const r = await profiles.get(p.id); if (!r) throw httpErr(404, 'no such profile'); return [200, r]; });
  on('PUT', '/api/profiles/:id', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await profiles.update(p.id, await readBody(req), who)]; });
  on('POST', '/api/profiles/:id/archive', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await profiles.archive(p.id, who)]; });
  on('PUT', '/api/keys/:id/profile', async (req, res, p) => { const who = await need(req, 'admin'); const b = await readBody(req); return [200, await profiles.assign(p.id, b.profileId || null, who)]; });
  on('GET', '/api/keys', async (req) => { await need(req, 'admin'); return [200, { keys: await store.listKeys(), ingestUrl: cfg.publicUrl + '/v1/ingest' }]; });
  on('POST', '/api/keys', async (req) => { const who = await need(req, 'admin'); return [201, await store.createKey(await readBody(req), who)]; });
  on('PATCH', '/api/keys/:id', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await store.renameKey(p.id, (await readBody(req)).name, who)]; });
  on('POST', '/api/keys/:id/revoke', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await store.revokeKey(p.id, who, (await readBody(req)).reason)]; });
  on('GET', '/api/desktop-configs', async (req) => { await need(req, 'admin'); const t = desktopConfigs.tlsInfo(); return [200, { configs: await desktopConfigs.list(), tls: t, signerKeyId: await desktopConfigs.signingKeyId(), publicUrl: cfg.publicUrl, ingestUrl: cfg.publicUrl + '/v1/ingest' }]; });
  on('POST', '/api/desktop-configs', async (req) => { const who = await need(req, 'admin'); return [201, await desktopConfigs.create(await readBody(req), who)]; });
  on('PUT', '/api/desktop-configs/:id/period', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await desktopConfigs.setPeriod(p.id, await readBody(req), who)]; });
  on('POST', '/api/desktop-configs/:id/revoke', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await desktopConfigs.revoke(p.id, who)]; });
  on('POST', '/api/keys/:id/rotate', async (req, res, p) => { const who = await need(req, 'admin'); return [201, await store.rotateKey(p.id, who)]; });
  on('GET', '/api/backups', async (req) => { await need(req, 'content'); const st = await backups.status(); let objects = []; let listError = null; if (st.configured) { try { objects = await backups.list(); } catch (e) { listError = e.message; } } return [200, { ...st, objects, listError }]; });
  on('PUT', '/api/backups/settings', async (req) => { const who = await need(req, 'admin'); return [200, await backups.putSettings(await readBody(req), who)]; });
  on('POST', '/api/backups/run', async (req) => { const who = await need(req, 'admin'); return [200, await backups.run(who, 'manual')]; });
  on('POST', '/api/backups/test', async (req) => { const who = await need(req, 'admin'); return [200, await backups.test(who)]; });
  // ---- click-and-go administration (web console) ----
  on('GET', '/api/setup', async (req) => { await need(req, 'admin'); return [200, await runtime.setupState()]; });
  on('POST', '/api/setup/complete', async (req) => { const who = await need(req, 'admin'); return [200, await runtime.completeSetup(who)]; });
  on('GET', '/api/storage', async (req) => { await need(req, 'admin'); return [200, await runtime.storageView()]; });
  on('PUT', '/api/storage', async (req) => { const who = await need(req, 'admin'); return [200, await runtime.putStorage(await readBody(req), who)]; });
  on('POST', '/api/storage/test', async (req) => { const who = await need(req, 'admin'); return [200, await runtime.testStorage(await readBody(req), who)]; });
  on('PUT', '/api/lake/settings', async (req) => { const who = await need(req, 'admin'); return [200, await runtime.putLake(await readBody(req), who)]; });
  on('GET', '/api/encryption', async (req) => { await need(req, 'admin'); const st = lake ? await lake.status() : {};
    return [200, { masterKey: cipher && cipher.enabled ? { kid: cipher.activeKid, source: 'server configuration (installer-generated secret file)' } : null, archiveEncryption: cfg.lake.encrypt !== false ? 'on' : 'off (OBS_LAKE_ENCRYPTION=false)',
      backupEncryption: 'on (AES-256-GCM, backup key)', unencryptedArchiveFiles: st.unencryptedFiles || 0, settings: await vault.settings(), keys: await vault.list() }]; });
  on('POST', '/api/encryption/rotate', async (req) => { const who = await need(req, 'admin'); const r = await vault.rotate(who); if (lake) lake.reset(); return [200, r]; });
  on('POST', '/api/encryption/rewrap', async (req) => { const who = await need(req, 'admin'); return [200, await vault.rewrap(who)]; });
  on('PUT', '/api/encryption/settings', async (req) => { const who = await need(req, 'admin'); return [200, await vault.putSettings(await readBody(req), who)]; });
  on('GET', '/api/sso', async (req) => { await need(req, 'admin'); return [200, await runtime.ssoView()]; });
  on('PUT', '/api/sso', async (req) => { const who = await need(req, 'admin'); return [200, await runtime.putSso(await readBody(req), who)]; });
  on('POST', '/api/sso/test', async (req) => { const who = await need(req, 'admin'); return [200, await runtime.testSso(await readBody(req), who)]; });
  // ---- 0.6.7 config push: endpoints, agent templates, provider keys (values never returned), groups, assignments, host status ----
  // 0.6.7.5: Content Configuration (console)
  const cc = () => { if (!contentConfigs) throw httpErr(404, 'not found'); return contentConfigs; };
  on('GET', '/api/content', async (req) => { await need(req); return [200, { ...(await cc().list()), connected: cc().connectedCount() }]; });
  on('GET', '/api/content/status', async (req) => { await need(req); return [200, { endpoints: await cc().status(), connected: cc().connectedCount() }]; });
  on('POST', '/api/content/repush', async (req) => { const who = await need(req, 'admin'); return [200, await cc().repush(who)]; });
  on('POST', '/api/content', async (req) => { const who = await need(req, 'admin'); return [201, await cc().importFile(await readBody(req), who)]; });
  on('GET', '/api/content/:id', async (req, res, p) => { await need(req); return [200, await cc().get(p.id)]; });
  on('GET', '/api/content/:id/download', async (req, res, p, q) => { const who = await need(req, 'admin'); const d = await cc().download(p.id, q.version);
    await store.audit('content.download', who, { id: p.id, version: d.version }, `Downloaded content configuration ${p.id} version ${d.version}`);
    return [200, JSON.stringify(d, null, 2), { 'content-type': 'application/json; charset=utf-8', 'content-disposition': `attachment; filename="${String(d.name || 'content').replace(/[^A-Za-z0-9._-]+/g, '-').slice(0, 60)}-v${d.version}.gtedge-content.json"` }]; });
  on('POST', '/api/content/:id/versions', async (req, res, p) => { const who = await need(req, 'admin'); return [201, await cc().importFile({ ...(await readBody(req)), configId: p.id }, who)]; });
  on('PUT', '/api/content/:id', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await cc().rename(p.id, await readBody(req), who)]; });
  on('DELETE', '/api/content/:id', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await cc().archive(p.id, who)]; });
  on('PUT', '/api/content/:id/assignments', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await cc().setAssignments(p.id, await readBody(req), who)]; });
  on('GET', '/api/push', async (req) => { await need(req); return [200, { ...(await configPush.list()), hosts: await configPush.status() }]; });
  on('GET', '/api/push/templates/:id', async (req, res, p) => { await need(req); return [200, await configPush.getTemplate(p.id)]; });
  on('POST', '/api/inference-endpoints', async (req) => { const who = await need(req, 'admin'); return [201, await configPush.saveEndpoint(null, await readBody(req), who)]; });
  on('PUT', '/api/inference-endpoints/:id', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await configPush.saveEndpoint(p.id, await readBody(req), who)]; });
  on('DELETE', '/api/inference-endpoints/:id', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await configPush.deleteEndpoint(p.id, who)]; });
  on('POST', '/api/agent-templates', async (req) => { const who = await need(req, 'admin'); return [201, await configPush.saveTemplate(null, await readBody(req), who)]; });
  on('PUT', '/api/agent-templates/:id', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await configPush.saveTemplate(p.id, await readBody(req), who)]; });
  on('DELETE', '/api/agent-templates/:id', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await configPush.deleteTemplate(p.id, who)]; });
  on('POST', '/api/provider-keys', async (req) => { const who = await need(req, 'admin'); return [201, await configPush.createKey(await readBody(req), who)]; });
  on('POST', '/api/provider-keys/:ref/rotate', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await configPush.rotateKey(p.ref, await readBody(req), who)]; });
  on('PATCH', '/api/provider-keys/:ref', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await configPush.updateKey(p.ref, await readBody(req), who)]; });
  on('POST', '/api/provider-keys/:ref/revoke', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await configPush.revokeKey(p.ref, who)]; });
  on('POST', '/api/provider-keys/:ref/purge-versions', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await configPush.purgeOldVersions(p.ref, who)]; });
  on('POST', '/api/groups', async (req) => { const who = await need(req, 'admin'); return [201, await configPush.saveGroup(null, await readBody(req), who)]; });
  on('PUT', '/api/groups/:id', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await configPush.saveGroup(p.id, await readBody(req), who)]; });
  on('PUT', '/api/assignments', async (req) => { const who = await need(req, 'admin'); return [200, await configPush.setAssignments(await readBody(req), who)]; });
  // ---- 0.6.7 Ask the logs: admin chatbot over read-only tool queries (never model-written SQL) ----
  on('GET', '/api/log-chat', async (req) => { await need(req, 'content'); return [200, await logChat.get()]; });
  on('PUT', '/api/log-chat', async (req) => { const who = await need(req, 'admin'); return [200, await logChat.put(await readBody(req), who)]; });
  on('POST', '/api/log-chat/test', async (req) => { const who = await need(req, 'admin'); return [200, await logChat.test(await readBody(req), who)]; });
  on('POST', '/api/log-chat/ask', async (req) => { const who = await need(req, 'content'); return [200, await logChat.ask((await readBody(req)).question, who), { 'cache-control': 'no-store' }]; });
  // ---- 0.6.7 Postgres connector (admin only): read-only roles on the reporting views; the connection string is shown once ----
  const noStore = { 'cache-control': 'no-store' };
  on('GET', '/api/pg-connector', async (req) => { await need(req, 'admin'); return [200, await pgConnector.view()]; });
  on('PUT', '/api/pg-connector', async (req) => { const who = await need(req, 'admin'); const b = await readBody(req); return [200, await pgConnector.setEnabled(b.enabled === true, who)]; });
  on('POST', '/api/pg-connector/roles', async (req) => { const who = await need(req, 'admin'); return [201, await pgConnector.createRole(await readBody(req), who), noStore]; });
  on('POST', '/api/pg-connector/roles/:role/rotate', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await pgConnector.rotate(decodeURIComponent(p.role), who), noStore]; });
  on('POST', '/api/pg-connector/roles/:role/revoke', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await pgConnector.revoke(decodeURIComponent(p.role), who)]; });
  // ---- log forwarding to SIEM / log-collection tools: every signed-in role may see the status (never credentials); changes need admin ----
  on('GET', '/api/forwarding', async (req) => { await need(req); return [200, await forwarding.view()]; });
  on('PUT', '/api/forwarding/:id', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await forwarding.put(p.id, await readBody(req), who)]; });
  on('POST', '/api/forwarding/:id/test', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await forwarding.test(p.id, await readBody(req), who)]; });
  on('POST', '/api/forwarding/:id/retry', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await forwarding.retryNow(p.id, who)]; });
  on('POST', '/api/forwarding/:id/skip-backlog', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await forwarding.skipBacklog(p.id, who)]; });
  on('GET', '/api/users', async (req) => { await need(req, 'admin'); return [200, { users: await users.list() }]; });
  on('POST', '/api/users', async (req) => { const who = await need(req, 'admin'); return [201, await users.create(await readBody(req), who)]; });
  on('PATCH', '/api/users/:email', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await users.update(decodeURIComponent(p.email), await readBody(req), who)]; });
  on('POST', '/api/users/:email/reset-password', async (req, res, p) => { const who = await need(req, 'admin'); return [200, await users.resetPassword(decodeURIComponent(p.email), who)]; });
  on('GET', '/api/settings', async (req) => { await need(req); return [200, await store.getSettings()]; });
  on('PUT', '/api/settings', async (req) => { const who = await need(req, 'admin'); return [200, await store.putSettings(await readBody(req), who)]; });
  on('POST', '/api/purge', async (req) => { const who = await need(req, 'admin'); return [200, await store.purge(who)]; });

  return async function handler(req, res) {
    const t0 = Date.now();
    res.setHeader('x-content-type-options', 'nosniff');
    res.setHeader('referrer-policy', 'no-referrer');
    res.setHeader('x-frame-options', 'DENY');
    res.setHeader('content-security-policy', "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'; form-action 'self'");
    if (isHttps(req)) res.setHeader('strict-transport-security', 'max-age=31536000');
    const url = new URL(req.url, 'http://x');
    try {
      if (url.pathname !== '/healthz' && !tlsOk(req)) throw httpErr(426, 'HTTPS (TLS 1.3) is required. Use the https:// address of this server.');
      // CSRF: state-changing browser calls must come from this origin (cookie sessions); API-key and bearer calls are exempt.
      if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method) && !req.headers.authorization && !req.headers['x-api-key']) {
        const origin = req.headers.origin; const host = req.headers['x-forwarded-host'] || req.headers.host;
        if (origin && new URL(origin).host !== host && origin !== cfg.publicUrl) throw httpErr(403, 'cross-site request refused');
      }
      // 0.6.5: read-only alert mode after a failed integrity check: nothing is written, Desktop is told to stop sending
      if (integrity && integrity.readOnly() && req.method !== 'GET' && req.method !== 'HEAD' && !/^\/auth\/(login|logout)$/.test(url.pathname)) {
        if (url.pathname === '/v1/ingest') return send(res, 503, { ok: false, serverIntegrity: 'tampered', error: 'this server failed its code integrity check and accepts no data; stop sending and alert your administrator' });
        return send(res, 423, { ok: false, serverIntegrity: 'tampered', error: 'read-only alert mode: the server failed its code integrity check, so no changes are accepted. See Settings, Integrity.' });
      }
      for (const r of routes) {
        if (r.method !== req.method) continue;
        const m = url.pathname.match(r.re); if (!m) continue;
        const out = await r.handler(req, res, m.groups || {}, Object.fromEntries(url.searchParams));
        if (out === null) { log('debug', `${req.method} ${url.pathname} stream`); return; }   // the handler answers itself (content stream)
        const [status, body, headers] = out;
        send(res, status, body, headers);
        log('debug', `${req.method} ${url.pathname} ${status} ${Date.now() - t0}ms`);
        return;
      }
      if (req.method === 'GET' && !url.pathname.startsWith('/api/') && !url.pathname.startsWith('/v1/') && serveStatic(res, url.pathname)) return;
      throw httpErr(404, 'not found');
    } catch (e) {
      const status = e.status || 500;
      if (status >= 500) log('error', `${req.method} ${url.pathname}: ${e.stack || e.message}`);
      if (!res.headersSent) send(res, status, { ok: false, error: status >= 500 && !e.expose ? 'server error' : e.message, ...(e.extra || {}), ...(e.retryAfter ? { retryAfterSeconds: e.retryAfter } : {}) }, e.retryAfter ? { 'retry-after': String(e.retryAfter) } : {});
      else res.end();
    }
  };
}
const escapeHtml = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
module.exports = { createApp };
