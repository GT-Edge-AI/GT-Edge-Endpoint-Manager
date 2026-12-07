-- 0.6.3: encrypted, signed Desktop config files with one-time enrollment tokens (docs/DESKTOP_CONFIG.md).
-- The token is stored only as a SHA-256 hash. It works once, expires, and can be revoked before use.
CREATE TABLE IF NOT EXISTS enrollment_tokens (
  id            TEXT PRIMARY KEY,
  token_hash    TEXT NOT NULL UNIQUE,
  label         TEXT NOT NULL,
  telemetry     JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  created_by    TEXT,
  expires_at    TIMESTAMPTZ NOT NULL,
  used_at       TIMESTAMPTZ,
  used_ip       TEXT,
  device_id     TEXT,
  key_id        TEXT,
  revoked_at    TIMESTAMPTZ,
  revoked_by    TEXT
);
CREATE INDEX IF NOT EXISTS enrollment_tokens_created ON enrollment_tokens (created_at DESC);

-- 0.6.3: single sign-on with admin approval. A person from an allowed domain who is not yet a user is added as a pending
-- (disabled) request; an admin approves it in Settings, Users and roles by choosing a role and enabling the account.
ALTER TABLE users ADD COLUMN IF NOT EXISTS pending BOOLEAN NOT NULL DEFAULT false;
