-- 0.6.7 (CONFIG_PUSH_CONTRACT.md): config push to EM-managed Desktops: external inference endpoints, agent templates and
-- per-host provider API keys (end-to-end encrypted to each host's X25519 key). Off and empty by default.
CREATE TABLE IF NOT EXISTS host_keys (
  key_id        TEXT PRIMARY KEY,              -- api_keys.id of the managed Desktop
  host_key_id   TEXT NOT NULL UNIQUE,          -- hk_...
  public_key    TEXT NOT NULL,                 -- X25519, 32 bytes base64url
  fingerprint   TEXT NOT NULL,                 -- sha256 hex of the 32 raw bytes
  registered_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  registered_ip TEXT
);
CREATE TABLE IF NOT EXISTS push_endpoints (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, provider TEXT NOT NULL, base_url TEXT NOT NULL, models JSONB NOT NULL DEFAULT '[]', headers JSONB NOT NULL DEFAULT '{}',
  auth JSONB NOT NULL DEFAULT '{"type":"none"}', is_default BOOLEAN NOT NULL DEFAULT false, enabled BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(), created_by TEXT NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_by TEXT NOT NULL, deleted_at TIMESTAMPTZ);
CREATE TABLE IF NOT EXISTS push_templates (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1, format TEXT NOT NULL DEFAULT 'gtedge-agent/1', content JSONB NOT NULL, mode TEXT NOT NULL DEFAULT 'create',
  enabled BOOLEAN NOT NULL DEFAULT true, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), created_by TEXT NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_by TEXT NOT NULL, deleted_at TIMESTAMPTZ);
CREATE TABLE IF NOT EXISTS provider_keys (
  key_ref TEXT PRIMARY KEY, provider TEXT NOT NULL, label TEXT, version INTEGER NOT NULL DEFAULT 1,
  value_enc TEXT NOT NULL,                     -- AES-256-GCM with the server master key; never returned, logged or audited
  last4 TEXT, show_last4 BOOLEAN NOT NULL DEFAULT false, expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(), created_by TEXT NOT NULL, rotated_at TIMESTAMPTZ, rotated_by TEXT, revoked_at TIMESTAMPTZ, revoked_by TEXT);
CREATE TABLE IF NOT EXISTS provider_key_versions (   -- older versions, encrypted, for audit only; purged on request
  key_ref TEXT NOT NULL, version INTEGER NOT NULL, value_enc TEXT, retired_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (key_ref, version));
CREATE TABLE IF NOT EXISTS push_groups (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, members JSONB NOT NULL DEFAULT '[]', created_by TEXT NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
-- what goes where: item = endpoint id, template id or key ref; target = 'all' | 'user:<email>' | 'host:<device id>' | 'group:<id>'; exclude = host-level exclusion wins
CREATE TABLE IF NOT EXISTS push_assignments (item_type TEXT NOT NULL CHECK (item_type IN ('endpoint','template','key')), item_id TEXT NOT NULL, target TEXT NOT NULL, exclude BOOLEAN NOT NULL DEFAULT false,
  created_by TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (item_type, item_id, target));
CREATE TABLE IF NOT EXISTS push_state (
  key_id TEXT PRIMARY KEY, version INTEGER NOT NULL DEFAULT 0, content_sha TEXT, pushed_at TIMESTAMPTZ,
  applied_version INTEGER, acked_at TIMESTAMPTZ, applied JSONB, errors JSONB, keys_held JSONB, skipped JSONB,
  pending_revoked JSONB NOT NULL DEFAULT '[]', delivered JSONB NOT NULL DEFAULT '{}');
