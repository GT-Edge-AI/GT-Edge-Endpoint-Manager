-- Admin web UI sessions (SSO or local break-glass login). Only a hash of the session id is stored.
CREATE TABLE admin_sessions (
  id          TEXT PRIMARY KEY,            -- sha256(session cookie value)
  subject     TEXT NOT NULL,               -- email or 'local-admin'
  name        TEXT,
  role        TEXT NOT NULL CHECK (role IN ('admin','auditor')),
  method      TEXT NOT NULL,               -- 'oidc' | 'local'
  ip          TEXT,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX admin_sessions_exp ON admin_sessions (expires_at);
