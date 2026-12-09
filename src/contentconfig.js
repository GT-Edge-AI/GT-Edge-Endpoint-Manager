'use strict';
// 0.6.7.5 (Tom, Dec 9 2026 10:02 AM): Content Configuration files (docs/CONTENT_CONFIG.md).
// Tom builds a GT Edge Desktop app for a customer, exports its Content Configuration (menus, sub menus, feature switches, settings,
// branding) and uploads it here. The Endpoint Manager checks it, gives it an id and a version, signs it with the config signing key,
// and pushes it to every assigned Desktop. Users do nothing.
//  - Push: a managed Desktop holds one outbound connection open (GET /v1/content/stream, server-sent events). When a file is uploaded
//    or assigned, every connected Desktop it applies to is told at once and fetches it (GET /v1/content). The Endpoint Manager still
//    never opens a connection to a computer, so no ports are opened on endpoints.
//  - Fallback: a Desktop that was offline checks GET /v1/content when it starts, when it reconnects and every 15 minutes.
//  - Status: each Desktop reports what it applied (POST /v1/content/ack); the console shows per endpoint the assigned, delivered and
//    applied version, live connection and any error or roll back.
const crypto = require('crypto');
const { httpErr } = require('./store');
const CS = require('./contentschema');

const RANK = (t) => (t.startsWith('host:') ? 4 : t.startsWith('user:') ? 3 : t.startsWith('group:') ? 2 : t === 'all' ? 1 : 0);
const STATUSES = ['applied', 'failed', 'rolled_back', 'too_old', 'cleared'];
const str = (v, n = 200) => String(v == null ? '' : v).trim().slice(0, n);
const devActor = (key) => ({ subject: 'device:' + (key.device_id || key.id), method: 'api_key', role: 'device' });

function createContentConfigs({ db, store, signingKey, targetsFor, log = () => {}, heartbeatMs = 25e3 }) {
  const need = (ok, msg, code = 400) => { if (!ok) throw httpErr(code, msg); };
  const streams = new Map();   // api key id -> Set of { res, key }

  async function getConfig(id) { const c = await db.get('SELECT * FROM content_configs WHERE id = $1 AND archived_at IS NULL', [id]); need(c, 'no such content configuration', 404); return c; }
  async function latest(id) { return db.get('SELECT config_id, version, doc, digest, uploaded_at, uploaded_by, notes, size_bytes FROM content_versions WHERE config_id = $1 ORDER BY version DESC LIMIT 1', [id]); }

  // ---------- console ----------
  async function list() {
    const configs = await db.all(`SELECT c.id, c.name, c.customer, c.created_by, c.created_at, c.updated_at,
        (SELECT max(version) FROM content_versions v WHERE v.config_id = c.id) AS version,
        (SELECT count(*)::int FROM content_versions v WHERE v.config_id = c.id) AS versions
      FROM content_configs c WHERE c.archived_at IS NULL ORDER BY lower(c.customer), lower(c.name)`);
    const assignments = await db.all('SELECT config_id, target, exclude FROM content_assignments ORDER BY config_id, target');
    return { configs, assignments, format: CS.FORMAT, limits: CS.LIM };
  }
  async function get(id) {
    const c = await getConfig(id);
    const versions = await db.all('SELECT version, digest, notes, size_bytes, uploaded_by, uploaded_at FROM content_versions WHERE config_id = $1 ORDER BY version DESC', [id]);
    const l = await latest(id); const assignments = await db.all('SELECT target, exclude FROM content_assignments WHERE config_id = $1 ORDER BY target', [id]);
    return { ...c, versions, current: l ? summary(l.doc) : null, assignments };
  }
  function summary(doc) {
    const c = doc.content || {}; const count = (ms) => (ms || []).reduce((n, m) => n + 1 + count(m.items), 0);
    return { name: doc.name, customer: doc.customer || '', version: doc.version, digest: doc.digest, menus: (c.menus || []).length, menuItems: count(c.menus), features: Object.keys(c.features || {}).length, settings: Object.keys(c.settings || {}).length,
      branding: c.branding ? Object.keys(c.branding).filter((k) => !['logo', 'logoDark'].includes(k) || c.branding[k]) : [] };
  }
  async function download(id, version) {
    await getConfig(id);
    const r = version ? await db.get('SELECT doc FROM content_versions WHERE config_id = $1 AND version = $2', [id, Number(version)]) : await latest(id);
    need(r, 'no such version', 404); return r.doc;
  }
  // upload a file exported from a Desktop (or edited by hand). New configuration, or a new version of an existing one.
  async function importFile(b = {}, actor) {
    const raw = b.file !== undefined ? b.file : b;
    let d; try { d = CS.validate(raw); } catch (e) { throw httpErr(400, 'This file cannot be used: ' + e.message); }
    const sourceDigest = d.digest;
    let id = b.configId ? str(b.configId, 40) : null;
    if (id) { need(/^cc_[a-f0-9]{12}$/.test(id), 'configId is not a content configuration id'); await getConfig(id); }
    const name = str(b.name, 120) || d.name; const customer = str(b.customer, 120) || d.customer || '';
    const s = await signingKey();
    const out = await db.tx(async (t) => {
      if (!id) { id = 'cc_' + crypto.randomBytes(6).toString('hex'); await t.run('INSERT INTO content_configs (id, name, customer, created_by) VALUES ($1,$2,$3,$4)', [id, name, customer, actor.subject]); }
      else await t.run('UPDATE content_configs SET name = $2, customer = $3, updated_at = now() WHERE id = $1', [id, name, customer]);
      await t.run('SELECT pg_advisory_xact_lock(727027)');
      const v = ((await t.get('SELECT max(version) AS v FROM content_versions WHERE config_id = $1', [id])).v || 0) + 1;
      const doc = CS.sign({ ...CS.body(d), name, customer, contentId: id, version: v, issuedAt: new Date().toISOString(), issuer: { product: 'GT Edge Endpoint Manager', keyId: s.keyId } }, s);
      const text = JSON.stringify(doc);
      await t.run('INSERT INTO content_versions (config_id, version, doc, digest, source_digest, notes, size_bytes, uploaded_by) VALUES ($1,$2,$3::jsonb,$4,$5,$6,$7,$8)', [id, v, text, doc.digest, sourceDigest, str(b.notes, 2000), Buffer.byteLength(text), actor.subject]);
      return { id, version: v, doc };
    });
    await store.audit('content.import', actor, { id: out.id, version: out.version, digest: out.doc.digest, name, customer }, `Uploaded the content configuration "${name}"${customer ? ' for ' + customer : ''}, version ${out.version}`);
    const notified = await notifyAll();
    return { id: out.id, version: out.version, digest: out.doc.digest, summary: summary(out.doc), notified };
  }
  async function rename(id, b, actor) {
    const c = await getConfig(id); const name = str(b.name, 120) || c.name; const customer = b.customer !== undefined ? str(b.customer, 120) : c.customer;
    await db.run('UPDATE content_configs SET name = $2, customer = $3, updated_at = now() WHERE id = $1', [id, name, customer]);
    await store.audit('content.rename', actor, { id, name, customer }, `Renamed the content configuration to "${name}"`); return { id, name, customer };
  }
  async function archive(id, actor) {
    const c = await getConfig(id);
    await db.tx(async (t) => { await t.run('DELETE FROM content_assignments WHERE config_id = $1', [id]); await t.run('UPDATE content_configs SET archived_at = now() WHERE id = $1', [id]); });
    await store.audit('content.archive', actor, { id }, `Archived the content configuration "${c.name}" (its Desktops go back to their built in content)`);
    return { id, archived: true, notified: await notifyAll() };
  }
  // targets: all, user:<email>, host:<device id>, group:<id>; exclude: host:<device id>
  async function setAssignments(id, b = {}, actor) {
    const c = await getConfig(id);
    const norm = (a) => [...new Set((Array.isArray(a) ? a : []).map((x) => str(x, 200)).filter(Boolean))];
    const targets = norm(b.targets); const excludes = norm(b.exclude);
    for (const t of targets) need(/^(all|user:.+|host:.+|group:grp_[a-f0-9]{12})$/.test(t), `"${t}": a target is all, user:<email>, host:<device id> or group:<id>`);
    for (const t of excludes) need(/^host:.+$/.test(t), `"${t}": only a single Desktop (host:<device id>) can be excluded`);
    const before = (await db.all('SELECT target, exclude FROM content_assignments WHERE config_id = $1', [id])).map((r) => (r.exclude ? '-' : '') + r.target);
    await db.tx(async (t) => {
      await t.run('DELETE FROM content_assignments WHERE config_id = $1', [id]);
      for (const x of targets) await t.run('INSERT INTO content_assignments (config_id, target, exclude, created_by) VALUES ($1,$2,false,$3)', [id, x, actor.subject]);
      for (const x of excludes) await t.run('INSERT INTO content_assignments (config_id, target, exclude, created_by) VALUES ($1,$2,true,$3)', [id, x, actor.subject]);
    });
    await store.audit('content.assign', actor, { id, from: before, targets, exclude: excludes }, `Assigned the content configuration "${c.name}" to ${targets.length ? targets.join(', ') : 'nobody'}${excludes.length ? ' (excluding ' + excludes.join(', ') + ')' : ''}`);
    return { id, targets, exclude: excludes, notified: await notifyAll() };
  }
  // send the current file again to every Desktop it applies to (for example after a Desktop reported a failure and the cause was fixed)
  async function repush(actor) { const n = await notifyAll(true); await store.audit('content.repush', actor, { notified: n }, `Asked ${n} connected Desktop${n === 1 ? '' : 's'} to check their content now`); return { notified: n }; }

  // ---------- what one Desktop gets ----------
  // The most specific assignment wins: this Desktop, then its user, then a Group, then all. Ties: the newest upload.
  async function resolve(key) {
    const t = await targetsFor(key);
    const rows = await db.all(`SELECT a.config_id, a.target, a.exclude, (SELECT max(uploaded_at) FROM content_versions v WHERE v.config_id = a.config_id) AS up
      FROM content_assignments a JOIN content_configs c ON c.id = a.config_id WHERE c.archived_at IS NULL`);
    const ex = new Set(rows.filter((r) => r.exclude && r.target === t.host).map((r) => r.config_id));
    const hits = rows.filter((r) => !r.exclude && t.targets.includes(r.target) && !ex.has(r.config_id) && r.up)
      .sort((a, b) => RANK(b.target) - RANK(a.target) || String(b.up).localeCompare(String(a.up)));
    if (!hits.length) return null;
    const l = await latest(hits[0].config_id); return l ? { configId: l.config_id, version: l.version, digest: l.digest, doc: l.doc, via: hits[0].target } : null;
  }
  const pointer = (r) => (r ? { configId: r.configId, version: r.version, digest: r.digest } : { configId: null, version: 0, digest: null });
  const etagOf = (r) => (r ? `${r.configId}.${r.version}.${r.digest.slice(0, 16)}` : 'none');
  async function forKey(key, { ifNoneMatch, desktopVersion } = {}) {
    const r = await resolve(key); const etag = etagOf(r);
    await db.run(`INSERT INTO content_state (key_id, config_id, version, digest, last_seen, desktop_version) VALUES ($1,$2,$3,$4,now(),$5)
      ON CONFLICT (key_id) DO UPDATE SET config_id = EXCLUDED.config_id, version = EXCLUDED.version, digest = EXCLUDED.digest, last_seen = now(), desktop_version = COALESCE(EXCLUDED.desktop_version, content_state.desktop_version)`,
    [key.id, r ? r.configId : null, r ? r.version : null, r ? r.digest : null, desktopVersion ? str(desktopVersion, 40) : null]);
    if (ifNoneMatch && ifNoneMatch === etag) return { notModified: true, etag };
    if (r) await db.run('UPDATE content_state SET delivered_at = now() WHERE key_id = $1', [key.id]);
    return { etag, content: r ? r.doc : null, ...pointer(r) };
  }
  async function ack(key, b = {}) {
    const status = str(b.status, 20); need(STATUSES.includes(status), `status must be one of ${STATUSES.join(', ')}`);
    const cid = b.configId ? str(b.configId, 40) : null; const v = b.version == null ? null : Number(b.version);
    need(cid === null || /^cc_[a-f0-9]{12}$/.test(cid), 'configId is not a content configuration id'); need(v === null || (Number.isInteger(v) && v >= 0), 'version must be a whole number');
    const error = b.error ? str(b.error, 500) : null; const digest = b.digest ? str(b.digest, 64) : null;
    const applied = status === 'applied' || status === 'cleared';
    await db.run(`INSERT INTO content_state (key_id, applied_config_id, applied_version, applied_digest, status, error, acked_at, last_seen, desktop_version) VALUES ($1,$2,$3,$4,$5,$6,now(),now(),$7)
      ON CONFLICT (key_id) DO UPDATE SET status = EXCLUDED.status, error = EXCLUDED.error, acked_at = now(), last_seen = now(), desktop_version = COALESCE(EXCLUDED.desktop_version, content_state.desktop_version),
        applied_config_id = CASE WHEN $8::boolean THEN EXCLUDED.applied_config_id ELSE content_state.applied_config_id END,
        applied_version = CASE WHEN $8::boolean THEN EXCLUDED.applied_version ELSE content_state.applied_version END,
        applied_digest = CASE WHEN $8::boolean THEN EXCLUDED.applied_digest ELSE content_state.applied_digest END`,
    [key.id, cid, v, digest, status, error, b.desktopVersion ? str(b.desktopVersion, 40) : null, applied]);
    if (!applied) await store.audit('content.apply_failed', devActor(key), { apiKeyId: key.id, deviceId: key.device_id || null, configId: cid, version: v, status, error }, `Desktop ${key.device_id || key.name || key.id} could not apply content configuration ${cid || ''} version ${v ?? ''} (${status}${error ? ': ' + error : ''}); it kept its last good content`);
    return { ok: true };
  }
  async function status() {
    const rows = await db.all(`SELECT k.id AS api_key_id, k.name, k.device_id, s.config_id, s.version, s.digest, s.delivered_at, s.notified_at, s.applied_config_id, s.applied_version, s.applied_digest, s.status, s.error, s.acked_at, s.last_seen, s.desktop_version
      FROM api_keys k LEFT JOIN content_state s ON s.key_id = k.id WHERE k.revoked_at IS NULL AND (s.key_id IS NOT NULL OR k.device_id IS NOT NULL) ORDER BY k.name`);
    return rows.map((r) => {
      const connected = streams.has(r.api_key_id) && streams.get(r.api_key_id).size > 0;
      const upToDate = (r.config_id || null) === (r.applied_config_id || null) && (r.config_id ? r.applied_version === r.version : true);
      const state = r.status === 'failed' || r.status === 'rolled_back' || r.status === 'too_old' ? r.status : !r.config_id && !r.applied_config_id ? 'built_in' : upToDate && r.status ? 'applied' : r.delivered_at ? 'delivered' : 'waiting';
      return { ...r, connected, state };
    });
  }

  // ---------- push channel (server-sent events over the Desktop's own outbound connection) ----------
  function sendEvent(res, ev, data) { try { res.write(`event: ${ev}\ndata: ${JSON.stringify(data)}\n\n`); return true; } catch (_) { return false; } }
  async function openStream(key, req, res) {
    res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8', 'cache-control': 'no-store', connection: 'keep-alive', 'x-accel-buffering': 'no' });
    res.write('retry: 10000\n\n');
    const entry = { res, key }; if (!streams.has(key.id)) streams.set(key.id, new Set()); streams.get(key.id).add(entry);
    const hb = setInterval(() => { try { res.write(': keep-alive\n\n'); } catch (_) {} }, heartbeatMs); hb.unref && hb.unref();
    const done = () => { clearInterval(hb); const s = streams.get(key.id); if (s) { s.delete(entry); if (!s.size) streams.delete(key.id); } };
    req.on('close', done); res.on('close', done); res.on('error', done);
    try { const r = await resolve(key); sendEvent(res, 'content', pointer(r)); } catch (e) { log('error', 'content stream: ' + e.message); }
    try { await db.run('INSERT INTO content_state (key_id, last_seen) VALUES ($1, now()) ON CONFLICT (key_id) DO UPDATE SET last_seen = now()', [key.id]); } catch (_) {}
  }
  // tell every connected Desktop what it should have now; each one fetches only if it differs from what it holds
  async function notifyAll(force = false) {
    let n = 0;
    for (const [keyId, set] of streams) {
      for (const entry of [...set]) {
        try { const r = await resolve(entry.key); if (sendEvent(entry.res, 'content', { ...pointer(r), ...(force ? { force: true } : {}) })) { n++; await db.run('UPDATE content_state SET notified_at = now() WHERE key_id = $1', [keyId]).catch(() => {}); } } catch (e) { log('error', 'content notify: ' + e.message); }
      }
    }
    return n;
  }
  function connectedCount() { let n = 0; for (const s of streams.values()) n += s.size; return n; }
  function closeAll() { for (const s of streams.values()) for (const e of s) { try { e.res.end(); } catch (_) {} } streams.clear(); }
  return { list, get, download, importFile, rename, archive, setAssignments, repush, resolve, forKey, ack, status, openStream, notifyAll, connectedCount, closeAll };
}
module.exports = { createContentConfigs };
