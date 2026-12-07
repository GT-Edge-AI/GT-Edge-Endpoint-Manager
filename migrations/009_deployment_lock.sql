-- 0.6.4: the Deployment country and data mode. Written once, then never changed (Tom, Dec 7 1:20 PM).
-- One row at most (id = 1). Any UPDATE, DELETE or TRUNCATE is refused by the database itself, so neither the console,
-- the API, the CLI nor a direct SQL session can change the lock. The row also binds the server to its host (Tom, 1:22 PM):
-- host_id is a SHA-256 of the host's product UUID or machine ID, and the row is signed with the server's Ed25519 key. Changing country means reinstalling with a fresh database.
CREATE TABLE IF NOT EXISTS deployment_lock (
  id                SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  country           TEXT NOT NULL CHECK (country ~ '^[A-Z]{2}$'),
  country_name      TEXT NOT NULL,
  mode              TEXT NOT NULL CHECK (mode IN ('us','usmil','ca','latam','eu','mena','africa','india','eastasia','sea','oceania','other','private')),
  server_id         TEXT NOT NULL,
  host_id           TEXT NOT NULL CHECK (host_id ~ '^[0-9a-f]{64}$'),
  host_id_source    TEXT NOT NULL,
  signer_public_key TEXT NOT NULL,
  signature         TEXT NOT NULL,
  suggested_country TEXT,
  suggestion_source TEXT,
  locked_by         TEXT NOT NULL,
  locked_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE OR REPLACE FUNCTION deployment_lock_write_once() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'deployment_lock is write-once: the deployment country can never be changed (reinstall with a fresh database)' USING ERRCODE = 'restrict_violation';
END $$;
DROP TRIGGER IF EXISTS deployment_lock_no_update ON deployment_lock;
CREATE TRIGGER deployment_lock_no_update BEFORE UPDATE OR DELETE ON deployment_lock FOR EACH ROW EXECUTE FUNCTION deployment_lock_write_once();
DROP TRIGGER IF EXISTS deployment_lock_no_truncate ON deployment_lock;
CREATE TRIGGER deployment_lock_no_truncate BEFORE TRUNCATE ON deployment_lock FOR EACH STATEMENT EXECUTE FUNCTION deployment_lock_write_once();

-- Audit events that happen while the database must stay empty for a restore (a refused restore attempt, a lock made by
-- the restore command). They are written into the audit chain right after the next successful restore, or at the next
-- start once the chain has records, and then removed from here.
CREATE TABLE IF NOT EXISTS pending_audit (
  id         BIGSERIAL PRIMARY KEY,
  kind       TEXT NOT NULL,
  actor      JSONB NOT NULL,
  detail     JSONB NOT NULL,
  message    TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
