'use strict';
const SEND = require('./sendlock');
const ALLOW = require('./allowlist');
// 0.6.5 (Tom, Dec 7 1:47 PM): Endpoint profiles. GT Edge Endpoint Manager is also the configuration tool for GT Edge Desktop endpoints.
// A profile sets what Desktop allows: models (from Desktop's own US / EU catalog; Chinese model families are never offered
// and are refused), engines, data mode (the server's locked mode or stricter), inference providers, telemetry level, update
// channel and the other settings Desktop already enforces (src/lib/settings.js, policy.js, regions.js in GT Edge Desktop).
// Every saved version is a signed document (Ed25519, the server's config signing key). Desktop receives it in the
// encrypted config file, at enrollment, and on every sync (GET /v1/profile), and must verify it before applying it.
// Format: docs/ENDPOINT_PROFILES.md.
const crypto = require('crypto');
const { httpErr } = require('./store');
const R = require('./regions');
const CAT = require('./geo/endpoint-catalog.json');

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const BLOCKED_RE = new RegExp('(^|[^a-z])(' + CAT.blockedFamilies.map(esc).join('|') + ')(?![a-z])', 'i');
const isBlocked = (s) => BLOCKED_RE.test(String(s || '').replace(/[_/:]/g, ' '));
const LEVELS = ['debug', 'info', 'warn', 'error'];
const CHANNELS = ['stable', 'beta', 'pinned'];
const MODEL_IDS = new Set(CAT.models.map((m) => m.id));
const PROVIDER_IDS = new Set(CAT.providers.map((p) => p.id));
const FEDRAMP_IDS = new Set(CAT.fedramp.map((f) => f.id));
// a mode may be narrowed, never widened: the server's mode, US Military under US Business, and Private Mode under any mode
function stricterModes(serverMode) {
  if (!serverMode) return [];
  const out = [serverMode]; if (serverMode === 'us') out.push('usmil'); if (serverMode !== 'private') out.push('private'); return out;
}
const DEFAULT_PROFILE = (mode) => ({
  dataMode: mode, localModelsOnly: false,
  models: { allow: CAT.models.map((m) => m.id), custom: [] },
  engines: ['llamacpp', 'ollama'], providers: [], fedramp: [],
  telemetry: { enabled: true, level: 'warn', conversations: true, systemEvents: true, accessLogs: true, modelChanges: true },
  send: { required: false, locked: false },
  allow: ALLOW.OFF(),
  updates: { channel: 'stable', pinnedVersion: '' },
  features: { documents: true, serverDocuments: true, webSearch: false, imageGeneration: true, videoGeneration: false, agents: true, customLogo: false },
  limits: { maxTokens: 8192, contextSize: 8192, monthlyBudgetUsd: 0, budgetHardStop: true },
  lockSettings: true, notes: '',
});
const bool = (v, d) => (v === undefined ? d : !!v);
const int = (v, d, lo, hi, what) => { if (v === undefined || v === null || v === '') return d; const n = Number(v); if (!Number.isInteger(n) || n < lo || n > hi) throw httpErr(400, `${what} must be a whole number from ${lo} to ${hi}`); return n; };

function validate(input = {}, serverMode) {
  const d = DEFAULT_PROFILE(serverMode); const p = {};
  const modes = stricterModes(serverMode); if (!modes.length) throw httpErr(409, 'lock the Deployment country first (Settings, Deployment country): profiles take their data mode from it');
  p.dataMode = input.dataMode || serverMode; if (!modes.includes(p.dataMode)) throw httpErr(400, `the data mode must be ${modes.map((m) => R.BY_ID[m].label).join(', ')} (this server is locked to ${R.BY_ID[serverMode].label}; a profile can only be stricter)`);
  p.localModelsOnly = p.dataMode === 'private' ? true : bool(input.localModelsOnly, d.localModelsOnly);
  const m = input.models || {};
  const allow = Array.isArray(m.allow) ? [...new Set(m.allow.map(String))] : d.models.allow;
  for (const id of allow) if (!MODEL_IDS.has(id)) throw httpErr(400, `unknown model "${id}"`);
  const custom = Array.isArray(m.custom) ? [...new Set(m.custom.map((x) => String(x).trim()).filter(Boolean))].slice(0, 50) : [];
  for (const c of custom) {
    if (!/^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,159}$/.test(c)) throw httpErr(400, `"${c}" is not a model name (for example ollama:llama3.2:3b or meta-llama/Llama-3.2-3B-Instruct)`);
    if (isBlocked(c)) throw httpErr(400, `"${c}" belongs to a Chinese model family, which GT Edge never allows`);
  }
  if (!allow.length && !custom.length) throw httpErr(400, 'allow at least one model');
  p.models = { allow, custom };
  const engines = Array.isArray(input.engines) ? [...new Set(input.engines)] : d.engines;
  for (const e of engines) if (!CAT.engines.some((x) => x.id === e)) throw httpErr(400, `unknown engine "${e}"`);
  if (!engines.length) throw httpErr(400, 'allow at least one engine');
  const remoteOk = !p.localModelsOnly && p.dataMode !== 'private';
  p.engines = remoteOk ? engines : engines.filter((e) => e !== 'remote');
  const providers = Array.isArray(input.providers) ? [...new Set(input.providers)] : [];
  for (const id of providers) if (!PROVIDER_IDS.has(id)) throw httpErr(400, `unknown or not allowed provider "${id}"`);
  const fedramp = Array.isArray(input.fedramp) ? [...new Set(input.fedramp)] : [];
  for (const id of fedramp) if (!FEDRAMP_IDS.has(id)) throw httpErr(400, `unknown FedRAMP service "${id}"`);
  if (p.dataMode === 'usmil' && providers.length) throw httpErr(400, 'US Military uses FedRAMP authorized services only: pick them under FedRAMP, not providers');
  p.providers = remoteOk && p.engines.includes('remote') && p.dataMode !== 'usmil' ? providers : [];
  p.fedramp = remoteOk && p.engines.includes('remote') && p.dataMode === 'usmil' ? fedramp : [];
  const t = input.telemetry || {};
  if (t.level !== undefined && !LEVELS.includes(t.level)) throw httpErr(400, 'telemetry level must be debug, info, warn or error');
  p.telemetry = { enabled: bool(t.enabled, true), level: t.level || 'warn', conversations: bool(t.conversations, true), systemEvents: bool(t.systemEvents, true), accessLogs: bool(t.accessLogs, true), modelChanges: bool(t.modelChanges, true) };
  // 0.6.6: "Require conversations be sent" also locks every send field; a profile that requires it cannot switch sending off
  p.send = SEND.normalize(input.send); p.telemetry = SEND.enforce(p.telemetry, p.send, 'the profile');
  // 0.6.7: model and provider allow list, off and empty unless an administrator sets it (ALLOWLIST_SCHEMA.md)
  p.allow = ALLOW.normalize(input.allow, { isBlocked });
  const u = input.updates || {};
  if (u.channel !== undefined && !CHANNELS.includes(u.channel)) throw httpErr(400, 'update channel must be stable, beta or pinned');
  const pinned = String(u.pinnedVersion || '').trim(); if ((u.channel || 'stable') === 'pinned' && !/^\d+\.\d+\.\d+$/.test(pinned)) throw httpErr(400, 'a pinned update channel needs a version such as 4.3.65');
  p.updates = { channel: u.channel || 'stable', pinnedVersion: (u.channel || 'stable') === 'pinned' ? pinned : '' };
  const f = input.features || {};
  p.features = Object.fromEntries(Object.entries(d.features).map(([k, v]) => [k, bool(f[k], v)]));
  if (p.dataMode !== 'us' || p.localModelsOnly) p.features.webSearch = false;   // Desktop allows its web search tool in US Business only
  const l = input.limits || {};
  p.limits = { maxTokens: int(l.maxTokens, d.limits.maxTokens, 0, 1048576, 'max output tokens'), contextSize: int(l.contextSize, d.limits.contextSize, 512, 1048576, 'context size'),
    monthlyBudgetUsd: int(l.monthlyBudgetUsd, 0, 0, 1000000, 'monthly budget'), budgetHardStop: bool(l.budgetHardStop, true) };
  p.lockSettings = bool(input.lockSettings, true);
  p.notes = String(input.notes || '').slice(0, 500);
  p.allowChineseModels = false;   // fixed: GT Edge never allows Chinese model families
  return p;
}

function createProfiles({ db, store, signer, deployment, integrity = () => ({ state: 'unknown' }) }) {
  const serverMode = async () => { const r = await deployment.get(); return r ? { mode: r.mode, country: r.country, serverId: r.server_id } : null; };
  async function sign(id, name, version, profile) {
    const s = await signer(); const dep = await serverMode();
    const doc = { type: 'gt-edge-em-endpoint-profile', v: 1, profileId: id, name, version, issuedAt: new Date().toISOString(), serverId: dep ? dep.serverId : null, deployment: dep ? { country: dep.country, mode: dep.mode, region: dep.mode, isEu: dep.mode === 'eu' } : null, signerKeyId: s.keyId, profile };
    const text = JSON.stringify(doc); const sig = crypto.sign(null, Buffer.from(text, 'utf8'), s.privateKey).toString('base64url');
    return { doc: text, sig };
  }
  const envelope = (row) => (row ? profileEnvelope(row.document, row.signature) : null);
  async function list() {
    return db.all(`SELECT p.id, p.name, p.version, p.profile, p.created_at, p.created_by, p.updated_at, p.updated_by, p.archived_at,
      (SELECT count(*)::int FROM api_keys k WHERE k.profile_id = p.id AND k.revoked_at IS NULL) AS devices,
      (SELECT count(*)::int FROM api_keys k WHERE k.profile_id = p.id AND k.revoked_at IS NULL AND k.profile_version_seen = p.version) AS current
      FROM endpoint_profiles p ORDER BY p.archived_at IS NOT NULL, lower(p.name)`);
  }
  const get = async (id) => { const r = await db.get('SELECT * FROM endpoint_profiles WHERE id = $1', [id]); if (r) r.document = JSON.parse(r.document); return r; };
  async function create(input, actor) {
    const dep = await serverMode(); const name = String(input.name || '').trim().slice(0, 80); if (!name) throw httpErr(400, 'give the profile a name');
    const profile = validate(input, dep && dep.mode); const id = 'prof_' + crypto.randomBytes(9).toString('base64url');
    const { doc, sig } = await sign(id, name, 1, profile);
    try { await db.run('INSERT INTO endpoint_profiles (id, name, version, profile, document, signature, created_by, updated_by) VALUES ($1,$2,1,$3::jsonb,$4,$5,$6,$6)', [id, name, JSON.stringify(profile), doc, sig, actor.subject]); }
    catch (e) { if (e.code === '23505') throw httpErr(409, `a profile named "${name}" already exists`); throw e; }
    await store.audit('profile.create', actor, { id, name, version: 1, profile }, `Created endpoint profile "${name}"`);
    return withWarnings(await get(id));
  }
  async function update(id, input, actor) {
    const cur = await get(id); if (!cur || cur.archived_at) throw httpErr(404, 'no such profile');
    const dep = await serverMode(); const name = String(input.name || cur.name).trim().slice(0, 80);
    const profile = validate({ ...cur.profile, ...input }, dep && dep.mode); const version = cur.version + 1;
    const { doc, sig } = await sign(id, name, version, profile);
    await db.run('UPDATE endpoint_profiles SET name = $2, version = $3, profile = $4::jsonb, document = $5, signature = $6, updated_at = now(), updated_by = $7 WHERE id = $1', [id, name, version, JSON.stringify(profile), doc, sig, actor.subject]);
    await store.audit('profile.update', actor, { id, name, version, from: cur.profile, to: profile }, `Changed endpoint profile "${name}" to version ${version}; devices pick it up on their next sync`);
    if (JSON.stringify((cur.profile || {}).allow || ALLOW.OFF()) !== JSON.stringify(profile.allow)) await store.audit('allowlist.update', actor, { profileId: id, name, version, from: (cur.profile || {}).allow || null, to: profile.allow }, `Changed the model and provider allow list in profile "${name}" (${profile.allow.enabled ? 'on' : 'off'})`);
    return withWarnings(await get(id));
  }
  const withWarnings = (r) => (r ? { ...r, allowWarnings: ALLOW.warnings(r.profile && r.profile.allow) } : r);
  async function archive(id, actor) {
    const cur = await get(id); if (!cur) throw httpErr(404, 'no such profile');
    const n = (await db.get('SELECT count(*)::int AS n FROM api_keys WHERE profile_id = $1 AND revoked_at IS NULL', [id])).n;
    if (n) throw httpErr(409, `move the ${n} device(s) using this profile to another profile first`);
    if (!cur.archived_at) { await db.run('UPDATE endpoint_profiles SET archived_at = now() WHERE id = $1', [id]); await store.audit('profile.archive', actor, { id, name: cur.name }, `Archived endpoint profile "${cur.name}"`); }
    return { ok: true };
  }
  async function assign(keyId, profileId, actor) {
    const k = await db.get('SELECT id, name, profile_id, revoked_at FROM api_keys WHERE id = $1', [keyId]); if (!k || k.revoked_at) throw httpErr(404, 'no such active device key');
    let p = null; if (profileId) { p = await get(profileId); if (!p || p.archived_at) throw httpErr(404, 'no such profile'); }
    await db.run('UPDATE api_keys SET profile_id = $2, profile_version_seen = NULL WHERE id = $1', [keyId, p ? p.id : null]);
    await store.audit('profile.assign', actor, { keyId, keyName: k.name, from: k.profile_id, to: p ? p.id : null, profileName: p ? p.name : null }, p ? `Assigned endpoint profile "${p.name}" to "${k.name}"` : `Removed the endpoint profile from "${k.name}"`);
    return { ok: true };
  }
  // Desktop sync: the signed profile for this API key, plus the server integrity state (so Desktop can stop sending)
  async function forKey(key, { ifVersion } = {}) {
    const row = await db.get('SELECT p.* FROM api_keys k JOIN endpoint_profiles p ON p.id = k.profile_id WHERE k.id = $1 AND p.archived_at IS NULL', [key.id]);
    const integ = integrity();
    if (!row) return { profile: null, integrity: integ };
    await db.run('UPDATE api_keys SET profile_version_seen = $2, profile_seen_at = now() WHERE id = $1', [key.id, row.version]);
    if (ifVersion && Number(ifVersion) === row.version) return { notModified: true, version: row.version, integrity: integ };
    return { profile: envelope(row), version: row.version, integrity: integ };
  }
  const catalog = async () => { const dep = await serverMode(); return { ...CAT, blockedFamilies: undefined, modes: stricterModes(dep && dep.mode).map((m) => R.BY_ID[m]), serverMode: dep ? dep.mode : null, defaults: dep ? DEFAULT_PROFILE(dep.mode) : null, levels: LEVELS, channels: CHANNELS, blockedNote: 'Chinese model families (for example Qwen, DeepSeek, Kimi, GLM, MiniMax, ERNIE, Hunyuan, Doubao, Yi) are never offered and are refused as custom models.' }; };
  return { list, get, create, update, archive, assign, forKey, catalog, envelope };
}
// What Desktop receives: the signed bytes exactly (documentJson) and, for convenience, the same document parsed. Desktop
// verifies the Ed25519 signature over the UTF-8 bytes of documentJson and then uses JSON.parse(documentJson).
const profileEnvelope = (text, signature) => ({ document: JSON.parse(text), documentJson: text, signature, alg: 'Ed25519' });
module.exports = { profileEnvelope, createProfiles, validate, isBlocked, stricterModes, CAT };
