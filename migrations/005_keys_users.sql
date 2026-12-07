-- 0.4.0: server-side encryption of everything written to object storage, and web-managed users.

-- Storage data keys (envelope encryption). Each key is 32 random bytes, stored only wrapped (AES-256-GCM) with the
-- server's master key (OBS_ENCRYPTION_KEYS). The active key encrypts new archive files; retired keys stay available
-- to read older files. Key material is never stored in plain form, logged or returned by the API.
CREATE TABLE IF NOT EXISTS storage_keys (
  kid         TEXT PRIMARY KEY,
  wrapped     TEXT NOT NULL,
  master_kid  TEXT NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  created_by  TEXT,
  retired_at  TIMESTAMPTZ
);

-- Which storage key encrypted each archive file (NULL = written unencrypted by 0.3.0).
ALTER TABLE lake_files ADD COLUMN IF NOT EXISTS key_id TEXT;
CREATE INDEX IF NOT EXISTS lake_files_seq ON lake_files (max_seq, min_seq);

-- People who may sign in to the web console. Local accounts have a password hash (scrypt); single sign-on accounts
-- are matched by email and get the role set here.
CREATE TABLE IF NOT EXISTS users (
  email          TEXT PRIMARY KEY,
  name           TEXT,
  role           TEXT NOT NULL CHECK (role IN ('admin', 'auditor', 'security')),
  password_hash  TEXT,
  must_change    BOOLEAN NOT NULL DEFAULT false,
  disabled       BOOLEAN NOT NULL DEFAULT false,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  created_by     TEXT,
  last_login_at  TIMESTAMPTZ,
  failed_logins  INTEGER NOT NULL DEFAULT 0,
  locked_until   TIMESTAMPTZ
);
