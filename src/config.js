'use strict';
// All settings come from environment variables (see .env.example). Nothing is read from files.
const num = (v, d) => { const n = Number(v); return Number.isFinite(n) && v !== '' && v != null ? n : d; };
function parseRetention(v, days) {
  if (v == null || String(v).trim() === '') return { value: days, unit: 'days' };
  const m = /^\s*(\d+)\s*(d|days?|w|weeks?|m|months?)\s*$/i.exec(String(v));
  if (!m) throw new Error('OBS_LOCAL_RETENTION must look like "90 days", "12 weeks" or "6 months"');
  const unit = { d: 'days', w: 'weeks', m: 'months' }[m[2][0].toLowerCase()];
  return { value: Number(m[1]), unit };
}
const bool = (v, d) => (v == null || v === '' ? d : /^(1|true|yes|on)$/i.test(String(v)));

// Secrets can come from files (Docker/Kubernetes secrets): set X_FILE instead of X.
const FILE_VARS = ['DATABASE_URL', 'OBS_DB_PASSWORD', 'OBS_ADMIN_TOKEN', 'OBS_OIDC_CLIENT_SECRET', 'OBS_BACKUP_S3_ACCESS_KEY_ID', 'OBS_BACKUP_S3_SECRET_ACCESS_KEY', 'OBS_BACKUP_KEYS'];
function withFiles(env) {
  const out = { ...env };
  for (const k of FILE_VARS) if (!out[k] && out[k + '_FILE']) out[k] = require('fs').readFileSync(out[k + '_FILE'], 'utf8').trim();
  // OBS_DB_PASSWORD (or its _FILE) fills in the password of DATABASE_URL, so the URL itself can live in plain config.
  if (out.OBS_DB_PASSWORD && (out.DATABASE_URL || out.OBS_DATABASE_URL)) {
    try { const u = new URL(out.DATABASE_URL || out.OBS_DATABASE_URL); u.password = encodeURIComponent(out.OBS_DB_PASSWORD); out.DATABASE_URL = u.toString(); } catch (_) {}
  }
  return out;
}

// Named backup targets. All use the S3-compatible API.
//   s3     AWS S3                    region e.g. us-east-1, endpoint https://s3.<region>.amazonaws.com
//   r2     Cloudflare R2             OBS_BACKUP_R2_ACCOUNT_ID (or an explicit endpoint), region auto
//   b2     Backblaze B2              region e.g. us-west-004 or eu-central-003, endpoint https://s3.<region>.backblazeb2.com; keyID + applicationKey
//   minio  MinIO / other S3 server   OBS_BACKUP_S3_ENDPOINT required, region defaults to us-east-1
const PROVIDERS = ['s3', 'r2', 'b2', 'minio', 'custom'];
function resolveBackupProvider(b, env) {
  if (!b.provider) b.provider = !b.endpoint ? 's3' : /r2\.cloudflarestorage\.com/.test(b.endpoint) ? 'r2' : /backblazeb2\.com/.test(b.endpoint) ? 'b2' : /amazonaws\.com/.test(b.endpoint) ? 's3' : 'custom';
  if (!PROVIDERS.includes(b.provider)) throw new Error('OBS_BACKUP_PROVIDER must be one of ' + PROVIDERS.join(', '));
  if (b.provider === 'r2') { if (!b.endpoint && env.OBS_BACKUP_R2_ACCOUNT_ID) b.endpoint = `https://${env.OBS_BACKUP_R2_ACCOUNT_ID}.r2.cloudflarestorage.com`; b.region = b.region || 'auto'; }
  else if (b.provider === 'b2') {
    if (!b.endpoint && b.region) b.endpoint = `https://s3.${b.region}.backblazeb2.com`;
    if (!b.region && b.endpoint) b.region = (/s3\.([^.]+)\.backblazeb2\.com/.exec(b.endpoint) || [])[1] || '';
    if (b.enabled && (!b.endpoint || !b.region)) throw new Error('Backblaze B2 needs OBS_BACKUP_S3_REGION (for example us-west-004; see your bucket endpoint, s3.<region>.backblazeb2.com)');
  } else if (b.provider === 'minio' || b.provider === 'custom') { b.region = b.region || 'us-east-1'; if (b.enabled && !b.endpoint) throw new Error('OBS_BACKUP_S3_ENDPOINT is required for MinIO / custom object storage'); }
  else b.region = b.region || 'us-east-1';
}
function loadConfig(rawEnv = process.env) {
  const env = withFiles(rawEnv);
  const host = env.OBS_HOST || '0.0.0.0';
  const port = num(env.OBS_PORT, 8088);
  const cfg = {
    host,
    port,
    // The address Desktop apps should use: an IP (http://203.0.113.10:8088) or a public URL (https://obs.example.com).
    // Shown in the web UI and returned with every new API key. Falls back to http://<host>:<port>.
    publicUrl: (env.OBS_PUBLIC_URL || '').replace(/\/+$/, '') || `http://${host === '0.0.0.0' ? 'localhost' : host}:${port}`,
    adminToken: env.OBS_ADMIN_TOKEN || '',
    // PostgreSQL is the database (Tom, Dec 5 2026). Standard libpq URL, e.g. postgres://obs:secret@db:5432/obs
    databaseUrl: env.DATABASE_URL || env.OBS_DATABASE_URL || '',
    dbPoolMax: num(env.OBS_DB_POOL_MAX, 10),
    // 0.6.7 Postgres connector: where reporting tools reach the database when the installer published it (for the connection string only)
    pgConnectorHost: env.OBS_PG_CONNECTOR_HOST || '', pgConnectorPort: num(env.OBS_PG_CONNECTOR_PORT, 0) || null, pgConnectorAllow: env.OBS_PG_CONNECTOR_ALLOW || '',
    // In-flight encryption to Postgres: disable | require | verify-full (verify-full checks the server cert + hostname).
    dbSslMode: (env.OBS_DB_SSLMODE || 'require').toLowerCase(),
    dbSslCaFile: env.OBS_DB_SSL_CA_FILE || '',
    // At-rest encryption of record payloads (AES-256-GCM, app-side). One or more keys "kid:base64key", comma separated;
    // the first one encrypts new data, all of them can decrypt. Or a file with the same content.
    encryptionKeys: env.OBS_ENCRYPTION_KEYS || '',
    encryptionKeysFile: env.OBS_ENCRYPTION_KEYS_FILE || '',
    requireEncryption: bool(env.OBS_REQUIRE_ENCRYPTION, true),
    // Keep log messages in a searchable plaintext column (true) or encrypt them too (false: search covers level, source, kind, device only).
    searchableMessages: bool(env.OBS_SEARCHABLE_MESSAGES, true),
    // Ingest only over TLS 1.3: direct TLS (OBS_TLS_CERT/KEY, minVersion TLSv1.3) or a trusted proxy that terminates TLS 1.3 (Cloudflare Tunnel).
    // What is captured. Conversation turns, system events, access logs, model changes and kill switch operations are always accepted.
    // Metrics and API-call / network events help with troubleshooting and are on by default; each can be switched off.
    acceptMetrics: bool(env.OBS_ACCEPT_METRICS, true),
    acceptApiCalls: bool(env.OBS_ACCEPT_API_CALLS, true),
    acceptLogs: bool(env.OBS_ACCEPT_LOGS, true),
    // 0.6.4: Deployment country suggestion and host binding
    serverPublicIp: env.OBS_SERVER_PUBLIC_IP || '',
    // 0.6.5: code integrity (src/integrity.js)
    tamperMode: /^readonly$/i.test(env.OBS_TAMPER_MODE || '') ? 'readonly' : 'refuse',
    requireSignedRelease: bool(env.OBS_REQUIRE_SIGNED_RELEASE, false),
    integrityIntervalSeconds: Number(env.OBS_INTEGRITY_INTERVAL_SECONDS || 300),
    geoipOnline: bool(env.OBS_GEOIP_ONLINE, true),
    hostIdFiles: (env.OBS_HOST_ID_FILES || '/host/product_uuid,/host/machine-id,/sys/class/dmi/id/product_uuid,/etc/machine-id').split(',').map((x) => x.trim()).filter(Boolean),
    // Forwarding to SIEM / log-collection tools (configured in the web console). OBS_FORWARDING=false switches the feature off
    // for the whole server (no destination can be turned on); default on, with every destination off until an admin enables it.
    forwarding: bool(env.OBS_FORWARDING, true),
    forwardingIntervalSeconds: Math.max(1, Number(env.OBS_FORWARDING_INTERVAL_SECONDS || 5) || 5),
    // Conversation text: true = store prompts and responses (encrypted); false = store only metadata and a SHA-256 fingerprint of each.
    captureContent: bool(env.OBS_CAPTURE_CONTENT, true),
    // Redaction applied to prompts and responses before they are hashed and stored: off | pii | custom
    // pii = emails, phone numbers, US SSNs, payment card numbers, IBANs, secrets/keys. custom = OBS_REDACT_PATTERNS (JSON array of {name, regex}) on top.
    redaction: (env.OBS_REDACTION || 'off').toLowerCase(),
    redactPatterns: env.OBS_REDACT_PATTERNS || '',
    maxContentBytes: num(env.OBS_MAX_CONTENT_BYTES, 256 * 1024),   // per prompt or response; longer text is cut and marked truncated
    // Scheduled encrypted backups to S3-compatible object storage (AWS S3, Cloudflare R2, MinIO ...). Credentials only from env / secret files.
    backup: {
      enabled: bool(env.OBS_BACKUP_ENABLED, false),
      schedule: env.OBS_BACKUP_SCHEDULE || '0 2 * * *',                  // cron, UTC; admins can change it in the web console
      retentionDays: num(env.OBS_BACKUP_RETENTION_DAYS, 35),
      minKeep: num(env.OBS_BACKUP_MIN_KEEP, 7),                         // rotation never removes the newest N backups
      provider: (env.OBS_BACKUP_PROVIDER || '').toLowerCase(),           // s3 | r2 | b2 | minio | custom (optional label; sets sensible defaults)
      endpoint: (env.OBS_BACKUP_S3_ENDPOINT || '').replace(/\/+$/, ''),   // empty = derived from the provider. MinIO: http://minio:9000
      region: env.OBS_BACKUP_S3_REGION || '',
      bucket: env.OBS_BACKUP_S3_BUCKET || '',
      prefix: env.OBS_BACKUP_S3_PREFIX || 'gt-edge-audit',
      accessKeyId: env.OBS_BACKUP_S3_ACCESS_KEY_ID || '',
      secretAccessKey: env.OBS_BACKUP_S3_SECRET_ACCESS_KEY || '',
      pathStyle: env.OBS_BACKUP_S3_PATH_STYLE == null || env.OBS_BACKUP_S3_PATH_STYLE === '' ? undefined : bool(env.OBS_BACKUP_S3_PATH_STYLE, true),
      keys: env.OBS_BACKUP_KEYS || '',                                   // kid:base64key (own key; falls back to the record encryption key)
      tmpDir: env.OBS_BACKUP_TMP_DIR || '',
      partSize: num(env.OBS_BACKUP_PART_BYTES, 16 * 1024 * 1024),         // multipart part size (advanced; object stores need at least 5 MiB except for tests)
    },
    requireHttps: bool(env.OBS_REQUIRE_HTTPS, true),
    // SSO for the admin web UI (OpenID Connect: Google Workspace, Microsoft Entra ID, Okta, or any OIDC provider).
    oidc: {
      issuer: (env.OBS_OIDC_ISSUER || '').replace(/\/+$/, ''),
      clientId: env.OBS_OIDC_CLIENT_ID || '',
      clientSecret: env.OBS_OIDC_CLIENT_SECRET || '',
      providerName: env.OBS_OIDC_PROVIDER_NAME || 'Single sign-on',
      scopes: env.OBS_OIDC_SCOPES || 'openid email profile',
      allowedDomains: (env.OBS_OIDC_ALLOWED_DOMAINS || '').split(',').map((x) => x.trim().toLowerCase()).filter(Boolean),
      securityEmails: (env.OBS_OIDC_SECURITY_EMAILS || '').split(',').map((x) => x.trim().toLowerCase()).filter(Boolean),   // events + access logs, no conversation text
      auditorEmails: (env.OBS_OIDC_AUDITOR_EMAILS || '').split(',').map((x) => x.trim().toLowerCase()).filter(Boolean),   // read-only role
      domainRole: ['approval', 'admin', 'auditor', 'security'].includes(env.OBS_OIDC_DOMAIN_ROLE) ? env.OBS_OIDC_DOMAIN_ROLE : '',   // 0.6.3: 'approval' = an admin approves each new person
      allowedEmails: (env.OBS_OIDC_ALLOWED_EMAILS || '').split(',').map((x) => x.trim().toLowerCase()).filter(Boolean),
    },
    localAdminLogin: bool(env.OBS_LOCAL_ADMIN_LOGIN, true),    // break-glass login with OBS_ADMIN_TOKEN, even when SSO is on
    sessionHours: num(env.OBS_SESSION_HOURS, 12),
    maxBodyBytes: num(env.OBS_MAX_BODY_BYTES, 5 * 1024 * 1024),
    maxBatchItems: num(env.OBS_MAX_BATCH_ITEMS, 5000),
    retentionDays: num(env.OBS_RETENTION_DAYS, 30),            // default; can be changed in the web UI
    localRetention: parseRetention(env.OBS_LOCAL_RETENTION, num(env.OBS_RETENTION_DAYS, 30)),   // e.g. "90 days", "12 weeks", "6 months"
    purgeIntervalMinutes: num(env.OBS_PURGE_INTERVAL_MINUTES, 60),
    trustProxy: bool(env.OBS_TRUST_PROXY, false),              // true when behind a TLS reverse proxy (X-Forwarded-For)
    tlsCert: env.OBS_TLS_CERT || '',                           // optional: serve HTTPS directly
    tlsKey: env.OBS_TLS_KEY || '',
    corsOrigin: env.OBS_CORS_ORIGIN || '',
    rateLimitPerMin: num(env.OBS_RATE_LIMIT_PER_MIN, 600),     // ingest requests per API key per minute (a 1,000,000 item backlog is 500 batches of 2,000)
    maxIngestInflight: num(env.OBS_MAX_INGEST_INFLIGHT, 8),    // 0.6.6: batches written at once; more get 429 with Retry-After
    logLevel: env.OBS_LOG_LEVEL || 'info',
  };
  if (!['off', 'pii', 'custom'].includes(cfg.redaction)) throw new Error('OBS_REDACTION must be off, pii or custom');
  if (cfg.redaction === 'custom') { try { const a = JSON.parse(cfg.redactPatterns || '[]'); if (!Array.isArray(a) || !a.length) throw new Error('empty'); for (const p of a) new RegExp(p.regex, 'g'); } catch (e) { throw new Error('OBS_REDACT_PATTERNS must be a JSON array of {"name","regex"}: ' + e.message); } }
  if (!['disable', 'require', 'verify-full'].includes(cfg.dbSslMode)) throw new Error('OBS_DB_SSLMODE must be disable, require or verify-full');
  if (cfg.oidc.issuer && !cfg.oidc.clientId) throw new Error('OBS_OIDC_CLIENT_ID is required when OBS_OIDC_ISSUER is set');
  cfg.lake = {
    // Streaming to object storage (the bucket configured with OBS_BACKUP_S3_*), as an Apache Iceberg table of Parquet files.
    enabled: bool(env.OBS_LAKE_ENABLED, false),
    encrypt: bool(env.OBS_LAKE_ENCRYPTION, true),   // server-side encryption of everything written to object storage (0.4.0)
    flushSeconds: Math.max(1, num(env.OBS_LAKE_FLUSH_SECONDS, 5)),
    batchMax: Math.max(10, num(env.OBS_LAKE_BATCH_MAX, 5000)),
    tenant: (env.OBS_LAKE_TENANT || 'default').trim(),
    prefix: (env.OBS_LAKE_PREFIX || 'lake').replace(/^\/+|\/+$/g, ''),
    namespace: env.OBS_LAKE_NAMESPACE || 'gt_edge',
    table: env.OBS_LAKE_TABLE || 'audit_records',
    maxManifests: Math.max(2, num(env.OBS_LAKE_MAX_MANIFESTS, 50)),
    backlogAlertRecords: num(env.OBS_LAKE_BACKLOG_ALERT_RECORDS, 50000),
    backlogAlertSeconds: num(env.OBS_LAKE_BACKLOG_ALERT_SECONDS, 300),
    auditEveryMinutes: num(env.OBS_LAKE_AUDIT_EVERY_MINUTES, 15),
    queryTimeoutMs: num(env.OBS_LAKE_QUERY_TIMEOUT_MS, 30000),
    extensionsDir: env.OBS_DUCKDB_EXTENSIONS_DIR || '',
    duckThreads: num(env.OBS_DUCKDB_THREADS, 2),
    duckMemory: env.OBS_DUCKDB_MEMORY || '512MB',
    tmpDir: env.OBS_LAKE_TMP_DIR || '',
  };
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(cfg.lake.tenant)) throw new Error('OBS_LAKE_TENANT may only contain letters, digits, _ and - (up to 64)');
  if (!/^[a-z0-9_]{1,64}$/.test(cfg.lake.namespace) || !/^[a-z0-9_]{1,64}$/.test(cfg.lake.table)) throw new Error('OBS_LAKE_NAMESPACE and OBS_LAKE_TABLE: lower-case letters, digits and _');
  resolveBackupProvider(cfg.backup, env);
  if (cfg.lake.enabled && !(cfg.backup.bucket && cfg.backup.accessKeyId && cfg.backup.secretAccessKey)) throw new Error('OBS_LAKE_ENABLED needs the object storage settings (OBS_BACKUP_S3_BUCKET and credentials, see docs/BACKUP.md)');
  if (cfg.backup.enabled) { try { require('./cron').parseCron(cfg.backup.schedule); } catch (e) { throw new Error('OBS_BACKUP_SCHEDULE: ' + e.message); } }
  if (!cfg.databaseUrl) throw new Error('DATABASE_URL is required (PostgreSQL connection string)');
  if ((cfg.tlsCert && !cfg.tlsKey) || (!cfg.tlsCert && cfg.tlsKey)) throw new Error('Set both OBS_TLS_CERT and OBS_TLS_KEY, or neither');
  return cfg;
}
module.exports = { loadConfig, withFiles, resolveBackupProvider, PROVIDERS };
