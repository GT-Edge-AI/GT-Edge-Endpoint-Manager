-- 0.6.7.5 (Tom, Dec 9 2026 10:02 AM): Content Configuration files. Tom builds a Desktop app per customer, exports its content
-- (menus, sub menus, feature switches, settings, branding) and the Endpoint Manager pushes it to every assigned Desktop.
-- Numbered 027 so it runs after 0.6.7.4's 026 (license period) whatever order the two releases are installed in.
CREATE TABLE IF NOT EXISTS content_configs (
  id TEXT PRIMARY KEY,                                -- cc_<12 hex>
  name TEXT NOT NULL, customer TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(), archived_at TIMESTAMPTZ);
CREATE TABLE IF NOT EXISTS content_versions (
  config_id TEXT NOT NULL REFERENCES content_configs(id), version INTEGER NOT NULL,
  doc JSONB NOT NULL,                                 -- the signed file exactly as Desktops get it
  digest TEXT NOT NULL, source_digest TEXT, notes TEXT NOT NULL DEFAULT '', size_bytes INTEGER NOT NULL DEFAULT 0,
  uploaded_by TEXT NOT NULL, uploaded_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (config_id, version));
-- target = 'all' | 'user:<email>' | 'host:<device id>' | 'group:<id>' (push_groups); exclude = a host level exclusion wins
CREATE TABLE IF NOT EXISTS content_assignments (
  config_id TEXT NOT NULL REFERENCES content_configs(id), target TEXT NOT NULL, exclude BOOLEAN NOT NULL DEFAULT false,
  created_by TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (config_id, target));
-- per endpoint (api key): what it should have, what it was sent, what it applied
CREATE TABLE IF NOT EXISTS content_state (
  key_id TEXT PRIMARY KEY, config_id TEXT, version INTEGER, digest TEXT, delivered_at TIMESTAMPTZ, notified_at TIMESTAMPTZ,
  applied_config_id TEXT, applied_version INTEGER, applied_digest TEXT, status TEXT, error TEXT, acked_at TIMESTAMPTZ, last_seen TIMESTAMPTZ, desktop_version TEXT);
