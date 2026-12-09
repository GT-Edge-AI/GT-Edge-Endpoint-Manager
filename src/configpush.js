'use strict';
// 0.6.7: config push to EM-managed GT Edge Desktops (CONFIG_PUSH_CONTRACT.md, docs/CONFIG_PUSH.md): external inference
// endpoint configs, agent config templates and per-host provider API keys.
//  - Pull only: the Desktop gets a signed "push" object on its profile check-in (GET /v1/profile). EM never connects to a host.
//  - Keys: entered once (masked), stored AES-256-GCM with the server master key, never returned, logged, audited, exported
//    or forwarded. Delivered only wrapped to the host's registered X25519 public key (ECIES: X25519 + HKDF-SHA256 + AES-256-GCM,
//    fresh ephemeral key, salt and iv on every delivery), bound to host, key ref, version and provider.
//  - A key or endpoint is delivered only when the host's signed allow list approves its provider (and model, for endpoints).
//  - Off and empty by default. Every change is audited by reference only.
const crypto = require('crypto');
const { httpErr } = require('./store');
const { canonical } = require('./integrity');
const ALLOW = require('./allowlist');

const LIM = { endpoints: 50, templates: 100, keys: 50, templateBytes: 256 * 1024, keyBytes: 8 * 1024, headers: 20 };
const SECRET_NAME = /authorization|api[-_]?key|token|secret|password|passwd|cookie|credential/i;
const SECRET_VALUE = /(\bsk-[A-Za-z0-9_-]{8,}|gtobs_[A-Za-z0-9_-]{8,}|\bBearer\s+\S{8,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bxox[abp]-[A-Za-z0-9-]{10,}|\bghp_[A-Za-z0-9]{20,})/;
const b64u = (b) => Buffer.from(b).toString('base64url');
const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');
const str = (v, n = 200) => String(v == null ? '' : v).trim().slice(0, n);
const X25519_SPKI = Buffer.from('302a300506032b656e032100', 'hex');
const xPub = (raw) => crypto.createPublicKey({ key: Buffer.concat([X25519_SPKI, raw]), format: 'der', type: 'spki' });
const WRAP_ALG = 'x25519-hkdf-sha256-aes256gcm';

// ECIES wrap of one key value to one host (contract section 3.3)
function wrapKey({ hostPublicKey, hostKeyId, keyRef, keyVersion, provider, value }) {
  const eph = crypto.generateKeyPairSync('x25519');
  const shared = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: xPub(Buffer.from(hostPublicKey, 'base64url')) });
  const ctx = `gtedge-em-key-wrap/1|${hostKeyId}|${keyRef}|${keyVersion}`;
  const salt = crypto.randomBytes(16); const iv = crypto.randomBytes(12);
  const okm = Buffer.from(crypto.hkdfSync('sha256', shared, salt, Buffer.from(ctx, 'utf8'), 32));
  const c = crypto.createCipheriv('aes-256-gcm', okm, iv); c.setAAD(Buffer.from(ctx + '|' + provider, 'utf8'));
  const ct = Buffer.concat([c.update(Buffer.from(value, 'utf8')), c.final()]);
  return { alg: WRAP_ALG, hostKeyId, epk: b64u(eph.publicKey.export({ format: 'der', type: 'spki' }).subarray(12)), salt: b64u(salt), iv: b64u(iv), ct: b64u(ct), tag: b64u(c.getAuthTag()) };
}
// The Desktop side, for tests and docs
function unwrapKey(w, { hostPrivateKey, keyRef, keyVersion, provider }) {
  const shared = crypto.diffieHellman({ privateKey: hostPrivateKey, publicKey: xPub(Buffer.from(w.epk, 'base64url')) });
  const ctx = `gtedge-em-key-wrap/1|${w.hostKeyId}|${keyRef}|${keyVersion}`;
  const okm = Buffer.from(crypto.hkdfSync('sha256', shared, Buffer.from(w.salt, 'base64url'), Buffer.from(ctx, 'utf8'), 32));
  const d = crypto.createDecipheriv('aes-256-gcm', okm, Buffer.from(w.iv, 'base64url')); d.setAAD(Buffer.from(ctx + '|' + provider, 'utf8')); d.setAuthTag(Buffer.from(w.tag, 'base64url'));
  return Buffer.concat([d.update(Buffer.from(w.ct, 'base64url')), d.final()]).toString('utf8');
}

function createConfigPush({ db, store, cipher, signingKey }) {
  const id = (p) => p + '_' + crypto.randomBytes(6).toString('hex');
  const need = (ok, msg) => { if (!ok) throw httpErr(400, msg); };
  const isLoopbackHttp = (u) => u.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname);

  // ---------- validation ----------
  function endpointFrom(b, cur = {}) {
    const e = { name: str(b.name ?? cur.name, 120), provider: str(b.provider ?? cur.provider, 120).toLowerCase(), base_url: str(b.baseUrl ?? cur.base_url, 2000),
      models: b.models !== undefined ? b.models : (cur.models || []), headers: b.headers !== undefined ? b.headers : (cur.headers || {}), auth: b.auth !== undefined ? b.auth : (cur.auth || { type: 'none' }),
      is_default: b.default !== undefined ? b.default === true : !!cur.is_default, enabled: b.enabled !== undefined ? b.enabled !== false : cur.enabled !== false };
    need(e.name, 'give the endpoint a name'); need(/^[a-z0-9][a-z0-9 ._:/@+-]{0,119}$/.test(e.provider), 'enter the provider label (for example azure-openai, openai, ollama); the allow list matches on it');
    let u; try { u = new URL(e.base_url); } catch (_) { u = null; }
    need(u && (u.protocol === 'https:' || isLoopbackHttp(u)) && !u.username && !u.password, 'the base URL must start with https:// (plain http only for a local engine on 127.0.0.1 or localhost), with no user name or password in it');
    need(!SECRET_VALUE.test(e.base_url) && ![...u.searchParams.keys()].some((k) => SECRET_NAME.test(k)), 'the base URL looks like it contains a key; use a provider key instead');
    need(Array.isArray(e.models) && e.models.length >= 1 && e.models.length <= 200, 'list the approved models on this endpoint (1 to 200)');
    e.models = [...new Set(e.models.map((m) => str(m, 200)).filter(Boolean))];
    need(e.headers && typeof e.headers === 'object' && !Array.isArray(e.headers) && Object.keys(e.headers).length <= LIM.headers, `headers: at most ${LIM.headers} name and value pairs`);
    const h = {}; for (const [k, v] of Object.entries(e.headers)) { const kk = str(k, 100); const vv = str(v, 1000); need(/^[A-Za-z0-9-]{1,100}$/.test(kk), `"${kk}" is not a header name`); need(!SECRET_NAME.test(kk) && !SECRET_VALUE.test(vv), `the header "${kk}" looks like a secret; put secrets in a provider key, not in headers`); h[kk] = vv; }
    e.headers = h;
    const a = e.auth || {}; need(['bearer', 'header', 'none'].includes(a.type), 'auth.type must be bearer, header or none');
    e.auth = a.type === 'none' ? { type: 'none' } : { type: a.type, ...(a.type === 'header' ? { header: str(a.header, 100) } : {}), keyRef: str(a.keyRef, 40) };
    if (a.type === 'header') need(/^[A-Za-z0-9-]{1,100}$/.test(e.auth.header), 'enter the header name the key goes in (for example api-key)');
    if (a.type !== 'none') need(/^key_[a-f0-9]{12}$/.test(e.auth.keyRef), 'pick the provider key for this endpoint');
    return e;
  }
  function templateFrom(b, cur = {}) {
    const t = { name: str(b.name ?? cur.name, 120), format: str(b.format ?? cur.format ?? 'gtedge-agent/1', 40), content: b.content !== undefined ? b.content : cur.content, mode: b.mode ?? cur.mode ?? 'create', enabled: b.enabled !== undefined ? b.enabled !== false : cur.enabled !== false };
    need(t.name, 'give the template a name'); need(['create', 'locked'].includes(t.mode), 'mode must be create or locked'); need(t.format === 'gtedge-agent/1', 'format must be gtedge-agent/1');
    need(t.content && typeof t.content === 'object' && !Array.isArray(t.content), 'content must be the agent configuration as a JSON object');
    const text = JSON.stringify(t.content); need(Buffer.byteLength(text) <= LIM.templateBytes, 'a template can be at most 256 KB');
    need(!SECRET_VALUE.test(text), 'the template contains something that looks like a key (sk-…, gtobs_…, Bearer …); keys go in provider keys');
    return t;
  }

  // ---------- console API ----------
  async function list() {
    const endpoints = await db.all('SELECT id, name, provider, base_url, models, headers, auth, is_default, enabled, created_at, created_by, updated_at, updated_by FROM push_endpoints WHERE deleted_at IS NULL ORDER BY lower(name)');
    const templates = await db.all('SELECT id, name, version, format, mode, enabled, length(content::text) AS bytes, created_at, updated_at, updated_by FROM push_templates WHERE deleted_at IS NULL ORDER BY lower(name)');
    const keys = (await db.all('SELECT key_ref, provider, label, version, last4, show_last4, expires_at, created_at, created_by, rotated_at, rotated_by, revoked_at, revoked_by FROM provider_keys ORDER BY revoked_at IS NOT NULL, created_at DESC'))
      .map(({ last4, show_last4, ...k }) => ({ ...k, show_last4, last4: show_last4 ? last4 : null, masked: show_last4 && last4 ? '••••' + last4 : '••••••••' }));
    const groups = await db.all('SELECT id, name, members, updated_at FROM push_groups ORDER BY lower(name)');
    const assignments = await db.all('SELECT item_type, item_id, target, exclude, created_by, created_at FROM push_assignments ORDER BY item_type, item_id, target');
    return { endpoints, templates, keys, groups, assignments, limits: LIM, encrypted: !!(cipher && cipher.enabled) };
  }
  async function getTemplate(tid) { const t = await db.get('SELECT * FROM push_templates WHERE id = $1 AND deleted_at IS NULL', [tid]); if (!t) throw httpErr(404, 'no such template'); return t; }
  async function saveEndpoint(eid, b, actor) {
    const cur = eid ? await db.get('SELECT * FROM push_endpoints WHERE id = $1 AND deleted_at IS NULL', [eid]) : null; if (eid && !cur) throw httpErr(404, 'no such endpoint');
    const e = endpointFrom(b, cur || {});
    if (e.auth.keyRef) need(await db.get('SELECT 1 AS x FROM provider_keys WHERE key_ref = $1 AND revoked_at IS NULL', [e.auth.keyRef]), 'that provider key does not exist or was revoked');
    const nid = eid || id('ep');
    if (cur) await db.run('UPDATE push_endpoints SET name=$2, provider=$3, base_url=$4, models=$5::jsonb, headers=$6::jsonb, auth=$7::jsonb, is_default=$8, enabled=$9, updated_at=now(), updated_by=$10 WHERE id=$1', [nid, e.name, e.provider, e.base_url, JSON.stringify(e.models), JSON.stringify(e.headers), JSON.stringify(e.auth), e.is_default, e.enabled, actor.subject]);
    else await db.run('INSERT INTO push_endpoints (id, name, provider, base_url, models, headers, auth, is_default, enabled, created_by, updated_by) VALUES ($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7::jsonb,$8,$9,$10,$10)', [nid, e.name, e.provider, e.base_url, JSON.stringify(e.models), JSON.stringify(e.headers), JSON.stringify(e.auth), e.is_default, e.enabled, actor.subject]);
    await store.audit(cur ? 'endpoint.update' : 'endpoint.create', actor, { id: nid, name: e.name, provider: e.provider, baseUrl: e.base_url, models: e.models, keyRef: e.auth.keyRef || null, enabled: e.enabled }, `${cur ? 'Changed' : 'Added'} the pushed inference endpoint "${e.name}"`);
    return { id: nid };
  }
  async function deleteEndpoint(eid, actor) {
    const cur = await db.get('SELECT name FROM push_endpoints WHERE id = $1 AND deleted_at IS NULL', [eid]); if (!cur) throw httpErr(404, 'no such endpoint');
    await db.run('UPDATE push_endpoints SET deleted_at = now(), updated_by = $2 WHERE id = $1', [eid, actor.subject]); await db.run("DELETE FROM push_assignments WHERE item_type = 'endpoint' AND item_id = $1", [eid]);
    await store.audit('endpoint.delete', actor, { id: eid, name: cur.name }, `Removed the pushed inference endpoint "${cur.name}"; Desktops remove it on their next check-in`); return { ok: true };
  }
  async function saveTemplate(tid, b, actor) {
    const cur = tid ? await getTemplate(tid) : null; const t = templateFrom(b, cur || {}); const nid = tid || id('tpl');
    if (cur) await db.run('UPDATE push_templates SET name=$2, version=version+1, format=$3, content=$4::jsonb, mode=$5, enabled=$6, updated_at=now(), updated_by=$7 WHERE id=$1', [nid, t.name, t.format, JSON.stringify(t.content), t.mode, t.enabled, actor.subject]);
    else await db.run('INSERT INTO push_templates (id, name, format, content, mode, enabled, created_by, updated_by) VALUES ($1,$2,$3,$4::jsonb,$5,$6,$7,$7)', [nid, t.name, t.format, JSON.stringify(t.content), t.mode, t.enabled, actor.subject]);
    await store.audit(cur ? 'template.update' : 'template.create', actor, { id: nid, name: t.name, mode: t.mode, contentSha256: sha256(canonical(t.content)) }, `${cur ? 'Changed' : 'Added'} the agent template "${t.name}"`);
    return { id: nid };
  }
  async function deleteTemplate(tid, actor) {
    const cur = await getTemplate(tid); await db.run('UPDATE push_templates SET deleted_at = now(), updated_by = $2 WHERE id = $1', [tid, actor.subject]); await db.run("DELETE FROM push_assignments WHERE item_type = 'template' AND item_id = $1", [tid]);
    await store.audit('template.delete', actor, { id: tid, name: cur.name }, `Removed the agent template "${cur.name}"`); return { ok: true };
  }
  function keyValue(v) { const s = String(v == null ? '' : v); need(s.trim().length >= 8, 'paste the API key (at least 8 characters)'); need(Buffer.byteLength(s) <= LIM.keyBytes, 'a key can be at most 8 KB'); need(cipher && cipher.enabled, 'the server master key is not configured, so keys cannot be stored'); return s.trim(); }
  async function createKey(b, actor) {
    const provider = str(b.provider, 120).toLowerCase(); need(/^[a-z0-9][a-z0-9 ._:/@+-]{0,119}$/.test(provider), 'enter the provider label (the allow list matches on it)');
    const v = keyValue(b.value); const ref = 'key_' + crypto.randomBytes(6).toString('hex'); const exp = b.expiresAt ? new Date(b.expiresAt) : null; if (exp) need(!Number.isNaN(+exp) && exp > new Date(), 'the expiry must be a future date');
    await db.run('INSERT INTO provider_keys (key_ref, provider, label, value_enc, last4, show_last4, expires_at, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)', [ref, provider, str(b.label, 120) || null, cipher.encrypt(v), v.slice(-4), b.showLast4 === true, exp ? exp.toISOString() : null, actor.subject]);
    await store.audit('provider_key.create', actor, { keyRef: ref, provider, version: 1, label: str(b.label, 120) || null }, `Added provider key ${ref} (${provider})`);
    return { keyRef: ref, version: 1 };
  }
  async function rotateKey(ref, b, actor) {
    const k = await db.get('SELECT * FROM provider_keys WHERE key_ref = $1 AND revoked_at IS NULL', [ref]); if (!k) throw httpErr(404, 'no such active key');
    const v = keyValue(b.value);
    await db.run('INSERT INTO provider_key_versions (key_ref, version, value_enc) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING', [ref, k.version, k.value_enc]);
    await db.run('UPDATE provider_keys SET value_enc=$2, last4=$3, version=version+1, rotated_at=now(), rotated_by=$4 WHERE key_ref=$1', [ref, cipher.encrypt(v), v.slice(-4), actor.subject]);
    await store.audit('provider_key.rotate', actor, { keyRef: ref, provider: k.provider, version: k.version + 1 }, `Rotated provider key ${ref}; hosts get version ${k.version + 1} on their next check-in`);
    return { keyRef: ref, version: k.version + 1 };
  }
  async function updateKey(ref, b, actor) {
    const k = await db.get('SELECT * FROM provider_keys WHERE key_ref = $1', [ref]); if (!k) throw httpErr(404, 'no such key');
    if (b.showLast4 !== undefined) await db.run('UPDATE provider_keys SET show_last4 = $2 WHERE key_ref = $1', [ref, b.showLast4 === true]);
    if (b.label !== undefined) await db.run('UPDATE provider_keys SET label = $2 WHERE key_ref = $1', [ref, str(b.label, 120) || null]);
    await store.audit('provider_key.update', actor, { keyRef: ref, showLast4: b.showLast4, label: b.label }, `Changed the display settings of provider key ${ref}`); return { ok: true };
  }
  async function revokeKey(ref, actor) {
    const k = await db.get('SELECT * FROM provider_keys WHERE key_ref = $1 AND revoked_at IS NULL', [ref]); if (!k) throw httpErr(404, 'no such active key');
    await db.run('UPDATE provider_keys SET revoked_at = now(), revoked_by = $2 WHERE key_ref = $1', [ref, actor.subject]);
    await store.audit('provider_key.revoke', actor, { keyRef: ref, provider: k.provider }, `Revoked provider key ${ref}; hosts delete it on their next check-in`); return { ok: true };
  }
  async function purgeOldVersions(ref, actor) {
    const r = await db.run('DELETE FROM provider_key_versions WHERE key_ref = $1', [ref]);
    await store.audit('provider_key.purge_versions', actor, { keyRef: ref, purged: r.changes || 0 }, `Purged the old versions of provider key ${ref}`); return { ok: true, purged: r.changes || 0 };
  }
  async function saveGroup(gid, b, actor) {
    const name = str(b.name, 80); need(name, 'give the group a name');
    const members = [...new Set((Array.isArray(b.members) ? b.members : []).map((m) => str(m, 200)).filter(Boolean))]; for (const m of members) need(/^(user|host):.{1,190}$/.test(m), `"${m}": members are user:<email> or host:<device id>`);
    const nid = gid || id('grp');
    try { await db.run('INSERT INTO push_groups (id, name, members, created_by) VALUES ($1,$2,$3::jsonb,$4) ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, members = EXCLUDED.members, updated_at = now()', [nid, name, JSON.stringify(members), actor.subject]); }
    catch (e) { if (e.code === '23505') throw httpErr(409, `a group named "${name}" already exists`); throw e; }
    await store.audit('group.update', actor, { id: nid, name, members }, `Saved the push group "${name}" (${members.length} members)`); return { id: nid };
  }
  async function setAssignments(b, actor) {
    const type = b.itemType; const item = str(b.itemId, 60); need(['endpoint', 'template', 'key'].includes(type), 'itemType must be endpoint, template or key');
    const table = { endpoint: ['push_endpoints', 'id', 'deleted_at IS NULL'], template: ['push_templates', 'id', 'deleted_at IS NULL'], key: ['provider_keys', 'key_ref', 'revoked_at IS NULL'] }[type];
    need(await db.get(`SELECT 1 AS x FROM ${table[0]} WHERE ${table[1]} = $1 AND ${table[2]}`, [item]), 'no such item');
    const norm = (arr) => [...new Set((Array.isArray(arr) ? arr : []).map((t) => str(t, 200)).filter(Boolean))];
    const targets = norm(b.targets); const excludes = norm(b.exclude);
    for (const t of targets) need(/^(all|user:.+|host:.+|group:grp_[a-f0-9]{12})$/.test(t), `"${t}": a target is all, user:<email>, host:<device id> or group:<id>`);
    for (const t of excludes) need(/^host:.+$/.test(t), `"${t}": only hosts can be excluded`);
    const before = await db.all('SELECT target, exclude FROM push_assignments WHERE item_type = $1 AND item_id = $2', [type, item]);
    await db.tx(async (t) => { await t.run('DELETE FROM push_assignments WHERE item_type = $1 AND item_id = $2', [type, item]);
      for (const x of targets) await t.run('INSERT INTO push_assignments (item_type, item_id, target, exclude, created_by) VALUES ($1,$2,$3,false,$4)', [type, item, x, actor.subject]);
      for (const x of excludes) await t.run('INSERT INTO push_assignments (item_type, item_id, target, exclude, created_by) VALUES ($1,$2,$3,true,$4) ON CONFLICT (item_type, item_id, target) DO UPDATE SET exclude = true', [type, item, x, actor.subject]); });
    await store.audit('assignment.update', actor, { itemType: type, itemId: item, from: before, targets, exclude: excludes }, `Assigned ${type} ${item} to ${targets.length ? targets.join(', ') : 'nobody'}${excludes.length ? ' (excluding ' + excludes.join(', ') + ')' : ''}`);
    return { ok: true };
  }

  // ---------- what one host gets ----------
  async function hostAllow(key) {
    const p = await db.get('SELECT p.profile FROM api_keys k JOIN endpoint_profiles p ON p.id = k.profile_id WHERE k.id = $1 AND p.archived_at IS NULL', [key.id]);
    if (p) return ALLOW.normalize(p.profile && p.profile.allow);
    const e = await db.get('SELECT allow FROM enrollment_tokens WHERE key_id = $1 ORDER BY used_at DESC NULLS LAST LIMIT 1', [key.id]);
    return ALLOW.normalize(e && e.allow ? e.allow : undefined);
  }
  async function targetsFor(key) {
    const dev = key.device_id || null; let user = null;
    if (dev) { const r = await db.get("SELECT actor FROM records WHERE device_id = $1 AND actor IS NOT NULL AND type IN ('conversation','event') ORDER BY seq DESC LIMIT 1", [dev]); user = r ? r.actor : null; }
    const mine = ['all', ...(dev ? ['host:' + dev] : []), ...(user ? ['user:' + user.toLowerCase(), 'user:' + user] : [])];
    const groups = (await db.all('SELECT id, members FROM push_groups')).filter((g) => (g.members || []).some((m) => mine.includes(m))).map((g) => 'group:' + g.id);
    return { targets: [...mine, ...groups], host: dev ? 'host:' + dev : null };
  }
  async function assigned(type, t) {
    const rows = await db.all('SELECT item_id, target, exclude FROM push_assignments WHERE item_type = $1', [type]);
    const ex = new Set(rows.filter((r) => r.exclude && r.target === t.host).map((r) => r.item_id));
    return new Set(rows.filter((r) => !r.exclude && t.targets.includes(r.target) && !ex.has(r.item_id)).map((r) => r.item_id));
  }
  async function build(key) {
    const t = await targetsFor(key); const allow = await hostAllow(key); const skipped = [];
    const why = (provider, model) => (!allow.enabled ? 'the allow list is off for this host, so nothing for a provider is delivered' : !ALLOW.providerOk(allow, provider) ? `the allow list does not approve the provider "${provider}"` : model !== undefined && !ALLOW.modelOk(allow, model) ? `the allow list does not approve the model "${model}"` : null);
    const epIds = await assigned('endpoint', t); const tplIds = await assigned('template', t); const keyIds = await assigned('key', t);
    const hk = await db.get('SELECT * FROM host_keys WHERE key_id = $1', [key.id]);
    const keys = [];
    for (const k of await db.all('SELECT * FROM provider_keys WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now()) ORDER BY key_ref')) {
      if (!keyIds.has(k.key_ref)) continue;
      const w = why(k.provider); if (w) { skipped.push({ item: k.key_ref, reason: w }); continue; }
      if (!hk) { skipped.push({ item: k.key_ref, reason: 'this host has not registered its public key yet (Desktop 4.3.72 or later does it at enrollment)' }); continue; }
      if (keys.length >= LIM.keys) { skipped.push({ item: k.key_ref, reason: `more than ${LIM.keys} keys for one host` }); continue; }
      keys.push(k);
    }
    const keyRefs = new Set(keys.map((k) => k.key_ref));
    const endpoints = [];
    for (const e of await db.all('SELECT * FROM push_endpoints WHERE deleted_at IS NULL AND enabled ORDER BY id')) {
      if (!epIds.has(e.id)) continue;
      const w = why(e.provider); if (w) { skipped.push({ item: e.id, reason: w }); continue; }
      const models = e.models.filter((m) => ALLOW.modelOk(allow, m)); if (!models.length) { skipped.push({ item: e.id, reason: 'the allow list approves none of its models' }); continue; }
      if (endpoints.length >= LIM.endpoints) { skipped.push({ item: e.id, reason: `more than ${LIM.endpoints} endpoints for one host` }); continue; }
      const k = e.auth.keyRef ? keys.find((x) => x.key_ref === e.auth.keyRef) : null;
      endpoints.push({ id: e.id, name: e.name, provider: e.provider, baseUrl: e.base_url, models, headers: e.headers, auth: e.auth.type === 'none' ? { type: 'none' } : { ...e.auth, keyVersion: k ? k.version : null }, default: e.is_default, enabled: true });
      if (e.auth.keyRef && !keyRefs.has(e.auth.keyRef)) skipped.push({ item: e.id, reason: `its key ${e.auth.keyRef} is not delivered to this host, so Desktop shows the endpoint as unavailable` });
    }
    const agentTemplates = [];
    for (const x of await db.all('SELECT * FROM push_templates WHERE deleted_at IS NULL AND enabled ORDER BY id')) {
      if (!tplIds.has(x.id)) continue; if (agentTemplates.length >= LIM.templates) { skipped.push({ item: x.id, reason: `more than ${LIM.templates} templates for one host` }); continue; }
      agentTemplates.push({ id: x.id, name: x.name, version: x.version, format: x.format, contentSha256: sha256(canonical(x.content)), content: x.content, mode: x.mode, enabled: true });
    }
    return { endpoints, agentTemplates, keys, hk, skipped };
  }
  // GET /v1/profile adds { push, pushSignature } for an EM-managed host. Returns null when nothing is pushed or was ever pushed.
  async function forKey(key) {
    const b = await build(key);
    let st = await db.get('SELECT * FROM push_state WHERE key_id = $1', [key.id]);
    const delivered = (st && st.delivered) || {};
    const now = new Date();
    let pending = ((st && st.pending_revoked) || []).filter((r) => now - new Date(r.revokedAt) < 90 * 86400e3);
    const current = new Set(b.keys.map((k) => k.key_ref));
    for (const ref of Object.keys(delivered)) if (!current.has(ref) && !pending.some((p) => p.keyRef === ref)) pending.push({ keyRef: ref, revokedAt: now.toISOString() });
    pending = pending.filter((p) => !current.has(p.keyRef));
    if (!b.endpoints.length && !b.agentTemplates.length && !b.keys.length && !pending.length && (!st || !st.version)) {
      // nothing to deliver: the answer keeps its old shape, but the console still shows why assigned items were skipped (version 0 = status only)
      if (b.skipped.length || st) await db.run(`INSERT INTO push_state (key_id, version, skipped) VALUES ($1, 0, $2::jsonb) ON CONFLICT (key_id) DO UPDATE SET skipped = EXCLUDED.skipped`, [key.id, JSON.stringify(b.skipped)]);
      return null;
    }
    const contentSha = sha256(canonical({ e: b.endpoints, t: b.agentTemplates.map((x) => [x.id, x.version, x.contentSha256]), k: b.keys.map((k) => [k.key_ref, k.version, k.provider, k.expires_at]), hk: b.hk ? b.hk.host_key_id : null, r: pending.map((p) => p.keyRef).sort() }));
    let version = st ? st.version : 0; if (!st || !st.version || st.content_sha !== contentSha) version++;
    const keys = b.keys.map((k) => ({ keyRef: k.key_ref, keyVersion: k.version, provider: k.provider, endpointIds: b.endpoints.filter((e) => e.auth.keyRef === k.key_ref).map((e) => e.id),
      wrapped: wrapKey({ hostPublicKey: b.hk.public_key, hostKeyId: b.hk.host_key_id, keyRef: k.key_ref, keyVersion: k.version, provider: k.provider, value: cipher.decrypt(k.value_enc) }), expiresAt: k.expires_at ? new Date(k.expires_at).toISOString() : null }));
    const push = { version, issuedAt: now.toISOString(), inferenceEndpoints: b.endpoints, agentTemplates: b.agentTemplates, keys, revoked: pending };
    const s = await signingKey();
    const pushSignature = { alg: 'Ed25519', keyId: s.keyId, signature: crypto.sign(null, Buffer.from(canonical(push), 'utf8'), s.privateKey).toString('base64url') };
    // first delivery of each key version to this host is audited (refs only)
    const nextDelivered = {};
    for (const k of b.keys) { nextDelivered[k.key_ref] = k.version; if (delivered[k.key_ref] !== k.version) await store.audit('provider_key.deliver', { subject: 'config-push', method: 'system', role: 'admin' }, { keyRef: k.key_ref, keyVersion: k.version, provider: k.provider, deviceId: key.device_id || null, apiKeyId: key.id, hostKeyId: b.hk.host_key_id }, `Delivered provider key ${k.key_ref} v${k.version} to ${key.device_id || key.name}, wrapped to its host key`); }
    for (const p of pending) if (delivered[p.keyRef] !== undefined) nextDelivered[p.keyRef] = delivered[p.keyRef];   // until the host confirms removal
    await db.run(`INSERT INTO push_state (key_id, version, content_sha, pushed_at, skipped, pending_revoked, delivered) VALUES ($1,$2,$3,now(),$4::jsonb,$5::jsonb,$6::jsonb)
      ON CONFLICT (key_id) DO UPDATE SET version = EXCLUDED.version, content_sha = EXCLUDED.content_sha, pushed_at = now(), skipped = EXCLUDED.skipped, pending_revoked = EXCLUDED.pending_revoked, delivered = EXCLUDED.delivered`,
    [key.id, version, contentSha, JSON.stringify(b.skipped), JSON.stringify(pending), JSON.stringify(nextDelivered)]);
    return { push, pushSignature, version };
  }
  async function registerHostKey(key, body = {}, ip) {
    if ((body.algorithm || 'x25519') !== 'x25519') throw httpErr(400, 'algorithm must be x25519');
    let raw; try { raw = Buffer.from(String(body.publicKey || ''), 'base64url'); } catch (_) { raw = Buffer.alloc(0); }
    if (raw.length !== 32) throw httpErr(400, 'publicKey must be a 32-byte X25519 public key, base64url');
    try { xPub(raw); } catch (_) { throw httpErr(400, 'publicKey is not a valid X25519 key'); }
    const fp = sha256(raw); const hostKeyId = 'hk_' + fp.slice(0, 16);
    const prev = await db.get('SELECT host_key_id FROM host_keys WHERE key_id = $1', [key.id]);
    const other = await db.get('SELECT key_id FROM host_keys WHERE host_key_id = $1', [hostKeyId]); if (other && other.key_id !== key.id) throw httpErr(409, 'this public key is registered for another host; generate a new keypair');
    await db.run('INSERT INTO host_keys (key_id, host_key_id, public_key, fingerprint, registered_ip) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (key_id) DO UPDATE SET host_key_id = EXCLUDED.host_key_id, public_key = EXCLUDED.public_key, fingerprint = EXCLUDED.fingerprint, registered_at = now(), registered_ip = EXCLUDED.registered_ip',
      [key.id, hostKeyId, b64u(raw), fp, String(ip || '').slice(0, 64)]);
    if (!prev || prev.host_key_id !== hostKeyId) await store.audit('host_key.register', { subject: 'device:' + (key.device_id || key.id), method: 'api_key', role: 'device', ip }, { apiKeyId: key.id, deviceId: key.device_id || null, hostKeyId, fingerprint: fp, replaced: prev ? prev.host_key_id : null }, `${key.device_id || key.name} registered host key ${hostKeyId}${prev ? ' (replacing ' + prev.host_key_id + '; keys are re-wrapped)' : ''}`);
    return { ok: true, hostKeyId, fingerprint: fp };
  }
  async function ack(key, body = {}) {
    const st = await db.get('SELECT * FROM push_state WHERE key_id = $1', [key.id]); if (!st) throw httpErr(409, 'nothing was pushed to this host');
    const v = Number(body.version); if (!Number.isInteger(v) || v < 1 || v > st.version) throw httpErr(400, 'version must be a pushed version');
    const a = body.applied && typeof body.applied === 'object' ? body.applied : {}; const removed = body.removed && Array.isArray(body.removed.keys) ? body.removed.keys.map((x) => str(x, 40)) : [];
    const keysHeld = (Array.isArray(a.keys) ? a.keys : []).slice(0, LIM.keys).map((k) => ({ keyRef: str(k.keyRef, 40), keyVersion: Number(k.keyVersion) || null, fingerprint: /^[a-f0-9]{8}$/.test(String(k.fingerprint || '')) ? k.fingerprint : null }));
    const errors = (Array.isArray(body.errors) ? body.errors : []).slice(0, 100).map((e) => ({ item: str(e.item, 60), code: str(e.code, 60) }));
    const pending = (st.pending_revoked || []).filter((p) => !removed.includes(p.keyRef)); const delivered = { ...(st.delivered || {}) }; for (const r of removed) if (!pending.some((p) => p.keyRef === r) && !keysHeld.some((k) => k.keyRef === r)) delete delivered[r];
    await db.run('UPDATE push_state SET applied_version = $2, acked_at = now(), applied = $3::jsonb, errors = $4::jsonb, keys_held = $5::jsonb, pending_revoked = $6::jsonb, delivered = $7::jsonb WHERE key_id = $1',
      [key.id, v, JSON.stringify({ endpoints: (a.endpoints || []).slice(0, LIM.endpoints).map((x) => str(x, 60)), templates: (a.templates || []).slice(0, LIM.templates).map((x) => str(x, 60)) }), JSON.stringify(errors), JSON.stringify(keysHeld), JSON.stringify(pending), JSON.stringify(delivered)]);
    if (errors.length || removed.length) await store.audit(errors.length ? 'push.failed' : 'push.keys_removed', { subject: 'device:' + (key.device_id || key.id), method: 'api_key', role: 'device' }, { apiKeyId: key.id, deviceId: key.device_id || null, version: v, errors, removedKeys: removed }, errors.length ? `${key.device_id || key.name} could not apply config push v${v}: ${errors.map((e) => e.item + ' ' + e.code).join(', ')}` : `${key.device_id || key.name} removed provider keys ${removed.join(', ')}`);
    return { ok: true };
  }
  async function status() {
    return db.all(`SELECT k.id AS api_key_id, k.name, k.device_id, h.host_key_id, h.fingerprint, h.registered_at, s.version, s.pushed_at, s.applied_version, s.acked_at, s.errors, s.keys_held, s.skipped, s.pending_revoked
      FROM api_keys k LEFT JOIN host_keys h ON h.key_id = k.id LEFT JOIN push_state s ON s.key_id = k.id WHERE k.revoked_at IS NULL AND (h.key_id IS NOT NULL OR s.key_id IS NOT NULL) ORDER BY k.name`);
  }
  return { list, getTemplate, saveEndpoint, deleteEndpoint, saveTemplate, deleteTemplate, createKey, rotateKey, updateKey, revokeKey, purgeOldVersions, saveGroup, setAssignments, forKey, registerHostKey, ack, status, build, targetsFor };
}
module.exports = { createConfigPush, wrapKey, unwrapKey, WRAP_ALG, LIM };
