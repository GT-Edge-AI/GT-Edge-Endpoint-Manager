-- 0.6.5 (Tom, Dec 7 1:47 PM): Endpoint profiles. The Log Server also configures GT Edge Desktop endpoints: model allow list,
-- engines, data mode, providers, logging, update channel. Each saved version is signed with the server's Ed25519 key;
-- Desktop pulls the signed profile for its API key (GET /v1/profile).
CREATE TABLE IF NOT EXISTS endpoint_profiles (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL,
  version     INTEGER NOT NULL DEFAULT 1,
  profile     JSONB NOT NULL,
  document    TEXT NOT NULL,           -- the signed document, the exact JSON bytes that were signed (not JSONB: key order matters)
  signature   TEXT NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  created_by  TEXT,
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_by  TEXT,
  archived_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS endpoint_profiles_name ON endpoint_profiles (lower(name)) WHERE archived_at IS NULL;
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS profile_id TEXT REFERENCES endpoint_profiles(id);
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS profile_version_seen INTEGER;
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS profile_seen_at TIMESTAMPTZ;
ALTER TABLE enrollment_tokens ADD COLUMN IF NOT EXISTS profile_id TEXT REFERENCES endpoint_profiles(id);
