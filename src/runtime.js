'use strict';
// Settings that administrators manage in the web console ("click and go"): object storage, streaming, single sign-on
// and the first-run setup state. Environment variables remain optional overrides: a value set in the environment wins
// and is shown as fixed in the console. Secrets entered in the console (storage secret key, SSO client secret) are
// stored encrypted with the server master key and are never returned by the API, logged or written to the audit log.
const crypto = require('crypto');
const { withFiles, resolveBackupProvider, PROVIDERS } = require('./config');
const { createS3 } = require('./s3');
const { httpErr } = require('./store');

const STORAGE_ENV = { provider: 'OBS_BACKUP_PROVIDER', endpoint: 'OBS_BACKUP_S3_ENDPOINT', region: 'OBS_BACKUP_S3_REGION', bucket: 'OBS_BACKUP_S3_BUCKET', prefix: 'OBS_BACKUP_S3_PREFIX',
  accessKeyId: 'OBS_BACKUP_S3_ACCESS_KEY_ID', secretAccessKey: 'OBS_BACKUP_S3_SECRET_ACCESS_KEY', pathStyle: 'OBS_BACKUP_S3_PATH_STYLE', r2AccountId: 'OBS_BACKUP_R2_ACCOUNT_ID' };
const LAKE_ENV = { enabled: 'OBS_LAKE_ENABLED', flushSeconds: 'OBS_LAKE_FLUSH_SECONDS' };
const SSO_ENV = { issuer: 'OBS_OIDC_ISSUER', clientId: 'OBS_OIDC_CLIENT_ID', clientSecret: 'OBS_OIDC_CLIENT_SECRET', providerName: 'OBS_OIDC_PROVIDER_NAME', allowedDomains: 'OBS_OIDC_ALLOWED_DOMAINS' };
const PROVIDER_NAMES = { s3: 'Amazon S3', r2: 'Cloudflare R2', b2: 'Backblaze B2', minio: 'MinIO', custom: 'Other S3-compatible storage' };

function createRuntime({ cfg, db, cipher, store, env = {}, fetchImpl = fetch }) {
  const E = withFiles(env);
  const set = (v) => v != null && String(v).trim() !== '';
  const locked = (map) => Object.fromEntries(Object.entries(map).map(([k, v]) => [k, set(E[v])]));
  const LOCK = { storage: locked(STORAGE_ENV), lake: locked(LAKE_ENV), sso: locked(SSO_ENV) };
  const listeners = [];
  const onChange = (fn) => listeners.push(fn);
  const notify = async (what) => { for (const fn of listeners) await fn(what); };
  const enc = (v) => { if (!v) return ''; if (!cipher.enabled) throw httpErr(400, 'the server master key is not configured, so secrets cannot be stored in the console'); return cipher.encrypt(v); };
  const dec = (v) => { try { return cipher.decrypt(v || ''); } catch (_) { return ''; } };
  async function getKey(key) { const r = await db.get('SELECT value FROM settings WHERE key = $1', [key]); return r ? r.value : {}; }
  async function putKey(key, value) { await db.run('INSERT INTO settings (key, value) VALUES ($1, $2::jsonb) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value', [key, JSON.stringify(value)]); }

  // ---------- object storage ----------
  const BASE = { ...cfg.backup };   // values from the environment at start-up
  function effectiveStorage(saved) {
    const pick = (k, envVal) => (LOCK.storage[k] ? envVal : saved[k] != null && saved[k] !== '' ? saved[k] : envVal);
    const b = {
      provider: pick('provider', E.OBS_BACKUP_PROVIDER ? String(E.OBS_BACKUP_PROVIDER).toLowerCase() : ''),
      endpoint: String(pick('endpoint', E.OBS_BACKUP_S3_ENDPOINT || '') || '').replace(/\/+$/, ''),
      region: pick('region', E.OBS_BACKUP_S3_REGION || ''),
      bucket: pick('bucket', E.OBS_BACKUP_S3_BUCKET || ''),
      prefix: pick('prefix', E.OBS_BACKUP_S3_PREFIX || 'gt-edge-audit'),
      accessKeyId: LOCK.storage.accessKeyId ? E.OBS_BACKUP_S3_ACCESS_KEY_ID : saved.accessKeyId || '',
      secretAccessKey: LOCK.storage.secretAccessKey ? E.OBS_BACKUP_S3_SECRET_ACCESS_KEY : dec(saved.secretAccessKey),
      pathStyle: LOCK.storage.pathStyle ? BASE.pathStyle : saved.pathStyle == null ? undefined : !!saved.pathStyle,
    };
    const r2 = pick('r2AccountId', E.OBS_BACKUP_R2_ACCOUNT_ID || '');
    resolveBackupProvider(b, { OBS_BACKUP_R2_ACCOUNT_ID: r2 });
    if ((b.provider === 'minio' || b.provider === 'custom') && b.pathStyle === undefined) b.pathStyle = true;
    return { ...b, r2AccountId: r2 };
  }
  async function applyStorage() { const e = effectiveStorage(await getKey('storage')); const { r2AccountId, ...b } = e; Object.assign(cfg.backup, b); return e; }
  async function storageView() {
    const saved = await getKey('storage'); const e = effectiveStorage(saved);
    return { provider: e.provider, providerName: PROVIDER_NAMES[e.provider] || e.provider, providers: PROVIDERS.map((p) => ({ id: p, name: PROVIDER_NAMES[p] })), endpoint: e.endpoint, region: e.region, bucket: e.bucket,
      prefix: e.prefix, accessKeyId: e.accessKeyId, secretSet: !!e.secretAccessKey, pathStyle: !!e.pathStyle, r2AccountId: e.r2AccountId, configured: !!(e.bucket && e.accessKeyId && e.secretAccessKey),
      lockedByServer: LOCK.storage, lastTest: saved.lastTest || null };
  }
  function validateStorage(c) {
    if (!PROVIDERS.includes(c.provider)) throw httpErr(400, 'choose a storage provider');
    if (!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(c.bucket || '')) throw httpErr(400, 'enter a valid bucket name (3-63 lower-case letters, digits, dots or hyphens)');
    if (c.endpoint && !/^https?:\/\/[^\s/]+/.test(c.endpoint)) throw httpErr(400, 'the endpoint must start with https:// (or http:// for a server on your own network)');
    if (c.prefix && !/^[A-Za-z0-9._\/-]{1,200}$/.test(c.prefix)) throw httpErr(400, 'the folder (prefix) may contain letters, digits, ".", "_", "-" and "/"');
    if (c.provider === 'b2' && !c.region && !c.endpoint) throw httpErr(400, 'Backblaze B2 needs the region from your bucket endpoint, for example us-west-004');
    if (c.provider === 'r2' && !c.endpoint && !c.r2AccountId) throw httpErr(400, 'Cloudflare R2 needs your account ID');
    if ((c.provider === 'minio' || c.provider === 'custom') && !c.endpoint) throw httpErr(400, 'enter the endpoint address of your storage server');
    if (!c.accessKeyId || !c.secretAccessKey) throw httpErr(400, 'enter the access key ID and the secret key');
  }
  const FIELDS = ['provider', 'endpoint', 'region', 'bucket', 'prefix', 'accessKeyId', 'pathStyle', 'r2AccountId'];
  async function candidate(patch) {
    const saved = await getKey('storage'); const next = { ...saved };
    for (const k of FIELDS) if (patch[k] !== undefined && !LOCK.storage[k]) next[k] = typeof patch[k] === 'string' ? patch[k].trim() : patch[k];
    if (patch.provider) next.provider = String(patch.provider).toLowerCase();
    if (set(patch.secretAccessKey) && !LOCK.storage.secretAccessKey) next.secretAccessKey = enc(String(patch.secretAccessKey).trim());
    return { saved, next, eff: effectiveStorage(next) };
  }
  const scrubber = (eff) => (m) => [eff.accessKeyId, eff.secretAccessKey].filter(Boolean).reduce((t, x) => t.split(x).join('[credential]'), String(m));
  async function probe(eff) {
    const s3 = createS3({ endpoint: eff.endpoint, region: eff.region, bucket: eff.bucket, prefix: eff.prefix, accessKeyId: eff.accessKeyId, secretAccessKey: eff.secretAccessKey, pathStyle: eff.pathStyle });
    const key = `_connection-test/${crypto.randomUUID()}.txt`; const body = Buffer.from('GT Edge Endpoint Manager connection test ' + new Date().toISOString());
    await s3.put(key, body); const got = await s3.get(key); if (!Buffer.from(got).equals(body)) throw new Error('the test object came back different');
    if (s3.del) await s3.del(key); else if (s3.delete) await s3.delete(key);
  }
  async function testStorage(patch, actor) {
    const { eff } = await candidate(patch || {}); validateStorage(eff);
    try { await probe(eff); } catch (e) {
      const msg = scrubber(eff)(e.message);
      await store.audit('storage.test', actor, { ok: false, provider: eff.provider, bucket: eff.bucket, error: msg }, `Object storage connection test FAILED: ${msg}`);
      throw httpErr(400, 'Connection test failed: ' + msg);
    }
    await store.audit('storage.test', actor, { ok: true, provider: eff.provider, bucket: eff.bucket, endpoint: eff.endpoint || 'aws' }, `Object storage connection test passed (${PROVIDER_NAMES[eff.provider]}, bucket ${eff.bucket})`);
    return { ok: true, message: `Connected: wrote, read and deleted a test object in ${eff.bucket}.` };
  }
  async function putStorage(patch, actor) {
    const { saved, next, eff } = await candidate(patch || {}); validateStorage(eff);
    // the archive must stay reachable: once records are archived, only the credentials can change
    const archived = await db.get('SELECT count(*)::int AS n FROM lake_files');
    const cur = effectiveStorage(saved);
    if (archived.n && cur.bucket && (eff.bucket !== cur.bucket || eff.endpoint !== cur.endpoint || eff.prefix !== cur.prefix)) throw httpErr(409, `The archive (${archived.n} files) is stored in ${cur.bucket}${cur.prefix ? '/' + cur.prefix : ''}. Bucket, endpoint and folder cannot change while it exists; only the access keys can be changed.`);
    if (patch.test !== false) {
      try { await probe(eff); } catch (e) { throw httpErr(400, 'Not saved: the connection test failed: ' + scrubber(eff)(e.message)); }
      next.lastTest = { ok: true, at: new Date().toISOString() };
    }
    await putKey('storage', next);
    const changed = FIELDS.filter((k) => JSON.stringify(saved[k]) !== JSON.stringify(next[k])); if (saved.secretAccessKey !== next.secretAccessKey) changed.push('secret key');
    await store.audit('storage.update', actor, { provider: eff.provider, bucket: eff.bucket, endpoint: eff.endpoint || 'aws', prefix: eff.prefix, changed }, `Object storage set to ${PROVIDER_NAMES[eff.provider]}, bucket ${eff.bucket}${changed.length ? ' (changed: ' + changed.join(', ') + ')' : ''}`);
    await applyStorage(); await notify('storage');
    return storageView();
  }

  // ---------- streaming ----------
  const LAKE_BASE = { enabled: cfg.lake.enabled, flushSeconds: cfg.lake.flushSeconds };
  async function applyLake() {
    const s = await getKey('lake');
    cfg.lake.enabled = LOCK.lake.enabled ? LAKE_BASE.enabled : s.enabled != null ? !!s.enabled : LAKE_BASE.enabled;
    cfg.lake.flushSeconds = LOCK.lake.flushSeconds ? LAKE_BASE.flushSeconds : s.flushSeconds || LAKE_BASE.flushSeconds;
  }
  async function putLake(patch, actor) {
    const s = await getKey('lake'); const next = { ...s };
    if (patch.enabled != null && !LOCK.lake.enabled) {
      next.enabled = !!patch.enabled;
      if (next.enabled && !(cfg.backup.bucket && cfg.backup.accessKeyId && cfg.backup.secretAccessKey)) throw httpErr(400, 'Set up object storage first (Settings, Object storage).');
      if (next.enabled && cfg.lake.encrypt !== false && !cipher.enabled) throw httpErr(400, 'Streaming needs the server master key for encryption, which is not configured on this server.');
    }
    if (patch.flushSeconds != null && !LOCK.lake.flushSeconds) { const n = Number(patch.flushSeconds); if (!Number.isInteger(n) || n < 1 || n > 3600) throw httpErr(400, 'the upload interval must be 1 to 3600 seconds'); next.flushSeconds = n; }
    await putKey('lake', next); await applyLake();
    await store.audit('lake.settings', actor, { from: s, to: next }, `Streaming to object storage ${cfg.lake.enabled ? 'on, every ' + cfg.lake.flushSeconds + ' s' : 'off'}`);
    await notify('lake');
    return { enabled: cfg.lake.enabled, flushSeconds: cfg.lake.flushSeconds, lockedByServer: LOCK.lake };
  }

  // ---------- single sign-on ----------
  const SSO_BASE = { ...cfg.oidc };
  function effectiveSso(s) {
    const pick = (k) => (LOCK.sso[k] ? SSO_BASE[k] : s[k] != null && s[k] !== '' ? s[k] : SSO_BASE[k]);
    return { issuer: String(pick('issuer') || '').replace(/\/+$/, ''), clientId: pick('clientId') || '', clientSecret: LOCK.sso.clientSecret ? SSO_BASE.clientSecret : dec(s.clientSecret) || SSO_BASE.clientSecret || '',
      providerName: pick('providerName') || 'Single sign-on', allowedDomains: LOCK.sso.allowedDomains ? SSO_BASE.allowedDomains : (s.allowedDomains || SSO_BASE.allowedDomains || []), domainRole: s.domainRole || SSO_BASE.domainRole || (LOCK.sso.allowedDomains ? 'admin' : 'auditor') };
  }
  async function applySso() { const e = effectiveSso(await getKey('sso')); Object.assign(cfg.oidc, { issuer: e.issuer, clientId: e.clientId, clientSecret: e.clientSecret, providerName: e.providerName, allowedDomains: e.allowedDomains, domainRole: e.domainRole }); }
  async function ssoView() {
    const e = effectiveSso(await getKey('sso'));
    return { enabled: !!(e.issuer && e.clientId), issuer: e.issuer, clientId: e.clientId, secretSet: !!e.clientSecret, providerName: e.providerName, allowedDomains: e.allowedDomains, domainRole: e.domainRole,
      redirectUri: cfg.publicUrl + '/auth/oidc/callback', lockedByServer: LOCK.sso };
  }
  async function putSso(patch, actor) {
    const s = await getKey('sso'); const next = { ...s };
    for (const k of ['issuer', 'clientId', 'providerName']) if (patch[k] !== undefined && !LOCK.sso[k]) next[k] = String(patch[k] || '').trim();
    if (patch.allowedDomains !== undefined && !LOCK.sso.allowedDomains) next.allowedDomains = (Array.isArray(patch.allowedDomains) ? patch.allowedDomains : String(patch.allowedDomains).split(',')).map((x) => String(x).trim().toLowerCase()).filter(Boolean);
    if (patch.domainRole !== undefined) { if (!['approval', 'admin', 'auditor', 'security'].includes(patch.domainRole)) throw httpErr(400, 'role must be approval, admin, auditor or security'); next.domainRole = patch.domainRole; }
    if (set(patch.clientSecret) && !LOCK.sso.clientSecret) next.clientSecret = enc(String(patch.clientSecret).trim());
    if (patch.clear === true) { for (const k of ['issuer', 'clientId', 'clientSecret']) if (!LOCK.sso[k]) next[k] = ''; }
    const e = effectiveSso(next);
    if (e.issuer && !/^https:\/\/[^\s]+$/.test(e.issuer)) throw httpErr(400, 'the issuer must be an https:// address');
    if (e.issuer && !e.clientId) throw httpErr(400, 'enter the client ID from your identity provider');
    await putKey('sso', next); await applySso();
    await store.audit('sso.update', actor, { issuer: e.issuer, clientId: e.clientId, providerName: e.providerName, allowedDomains: e.allowedDomains, domainRole: e.domainRole, secretChanged: set(patch.clientSecret) }, e.issuer ? `Single sign-on set to ${e.providerName} (${e.issuer})` : 'Single sign-on turned off');
    await notify('sso');
    return ssoView();
  }
  async function testSso(patch, actor) {
    const issuer = String((patch && patch.issuer) || cfg.oidc.issuer || '').replace(/\/+$/, '');
    if (!/^https:\/\//.test(issuer)) throw httpErr(400, 'enter the issuer address first');
    let ok = false; let msg;
    try { const r = await fetchImpl(issuer + '/.well-known/openid-configuration'); const d = r.ok ? await r.json() : null; ok = !!(d && d.authorization_endpoint && d.token_endpoint && d.jwks_uri); msg = ok ? `Found ${d.issuer}` : `HTTP ${r.status}: not an OpenID Connect issuer`; } catch (e) { msg = e.message; }
    await store.audit('sso.test', actor, { issuer, ok, message: msg }, `Single sign-on discovery ${ok ? 'passed' : 'FAILED'} for ${issuer}`);
    if (!ok) throw httpErr(400, 'Could not reach the identity provider: ' + msg);
    return { ok, message: msg };
  }

  // ---------- first-run setup ----------
  async function setupState() {
    const s = await getKey('setup');
    const users = await db.get("SELECT count(*)::int AS n, count(*) FILTER (WHERE role = 'admin' AND NOT disabled AND password_hash IS NOT NULL)::int AS admins FROM users");
    const keys = await db.get('SELECT count(*)::int AS n FROM api_keys WHERE revoked_at IS NULL');
    const records = await db.get('SELECT count(*)::int AS n FROM records WHERE type <> \'admin\'');
    const backup = await getKey('backup');
    let dep = null; try { dep = await db.get('SELECT country FROM deployment_lock WHERE id = 1'); } catch (_) {}
    return { completed: !!s.completed, completedAt: s.completedAt || null, masterKey: cipher.enabled ? cipher.activeKid : null,
      steps: { account: users.admins > 0, storage: !!(cfg.backup.bucket && cfg.backup.accessKeyId && cfg.backup.secretAccessKey), streaming: !!cfg.lake.enabled, encryption: cfg.lake.encrypt !== false && cipher.enabled,
        backups: !!backup.enabled, sso: !!(cfg.oidc.issuer && cfg.oidc.clientId), apiKeys: keys.n > 0, deployment: !!dep },
      emptyDatabase: records.n === 0 };
  }
  async function completeSetup(actor) {
    await putKey('setup', { completed: true, completedAt: new Date().toISOString(), completedBy: actor.subject });
    await store.audit('setup.complete', actor, await setupState(), 'First-run setup completed');
    return setupState();
  }

  async function load() { await applyStorage(); await applyLake(); await applySso(); }
  return { load, onChange, storageView, putStorage, testStorage, putLake, ssoView, putSso, testSso, setupState, completeSetup, LOCK };
}
module.exports = { createRuntime };
