-- GT Edge Observability Server: initial schema (PostgreSQL 13+).

-- API keys issued to GT Edge Desktop apps (one per app/device). Only a SHA-256 hash of the key is stored.
CREATE TABLE api_keys (
  id            TEXT PRIMARY KEY,
  name          TEXT NOT NULL,
  prefix        TEXT NOT NULL,              -- first characters of the key, safe to show
  hash          TEXT NOT NULL UNIQUE,       -- sha256(key), hex
  device_id     TEXT,                       -- bound on first use (or set when the key is created)
  note          TEXT,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_used_at  TIMESTAMPTZ,
  last_ip       TEXT,
  revoked_at    TIMESTAMPTZ,
  rotated_from  TEXT REFERENCES api_keys(id),
  rotated_to    TEXT
);

CREATE TABLE devices (
  id           TEXT PRIMARY KEY,
  key_id       TEXT REFERENCES api_keys(id),
  name         TEXT,
  hostname     TEXT,
  platform     TEXT,
  arch         TEXT,
  os           TEXT,
  app_name     TEXT,
  app_version  TEXT,
  edition      TEXT,
  first_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen    TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_ip      TEXT,
  system       TEXT                         -- latest system snapshot (encrypted JSON), for the device page
);

-- The audit trail. Every log line, event, metric, system snapshot and admin action is one append-only,
-- hash-chained record: hash = sha256(prev_hash || canonical(record)). See docs/PROTOCOL.md "Integrity".
CREATE TABLE records (
  seq          BIGINT PRIMARY KEY,
  id           TEXT NOT NULL UNIQUE,        -- client id (uuid) for de-duplication
  device_id    TEXT NOT NULL,               -- 'server' for admin records
  type         TEXT NOT NULL CHECK (type IN ('log','event','metric','system','admin')),
  ts           TIMESTAMPTZ NOT NULL,        -- when it happened (client clock)
  received_at  TIMESTAMPTZ NOT NULL,        -- when the server stored it
  level        TEXT,                        -- logs
  kind         TEXT,                        -- events / admin action
  name         TEXT,                        -- metric name / event name / log source
  message      TEXT,                        -- log message / event summary
  value        DOUBLE PRECISION,            -- metrics
  data         TEXT NOT NULL,               -- canonical JSON (sorted keys), exactly what was hashed
  prev_hash    TEXT NOT NULL,
  hash         TEXT NOT NULL
);
CREATE INDEX records_ts        ON records (ts);
CREATE INDEX records_dev_ts    ON records (device_id, ts);
CREATE INDEX records_type_ts   ON records (type, ts);
CREATE INDEX records_level     ON records (level) WHERE level IS NOT NULL;
CREATE INDEX records_name      ON records (name)  WHERE name  IS NOT NULL;
CREATE INDEX records_fts       ON records USING GIN (to_tsvector('simple', coalesce(message,'') || ' ' || coalesce(name,'') || ' ' || coalesce(kind,'')));

-- Single row holding the head of the chain; locked FOR UPDATE while appending so the chain stays linear.
CREATE TABLE chain_head (
  id    INT PRIMARY KEY CHECK (id = 1),
  seq   BIGINT NOT NULL,
  hash  TEXT NOT NULL
);
INSERT INTO chain_head (id, seq, hash) VALUES (1, 0, repeat('0', 64));

-- When retention removes old records, the last removed record's seq + hash is kept here, so the remaining
-- chain can still be verified from that point. Anchors are append-only too.
CREATE TABLE chain_anchors (
  id         BIGSERIAL PRIMARY KEY,
  seq        BIGINT NOT NULL,
  hash       TEXT NOT NULL,
  removed    BIGINT NOT NULL,
  reason     TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE settings (
  key    TEXT PRIMARY KEY,
  value  JSONB NOT NULL
);

-- Append-only enforcement in the database itself:
-- records and anchors can never be updated; records can only be deleted by the retention job,
-- which sets the transaction-local flag obs.allow_purge = 'on' and deletes oldest-first.
CREATE FUNCTION obs_block_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' AND TG_TABLE_NAME = 'records' AND current_setting('obs.allow_purge', true) = 'on' THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'GT Edge Observability: % on % is not allowed (append-only audit trail)', TG_OP, TG_TABLE_NAME;
END $$;

CREATE TRIGGER records_no_update BEFORE UPDATE ON records FOR EACH ROW EXECUTE FUNCTION obs_block_change();
CREATE TRIGGER records_no_delete BEFORE DELETE ON records FOR EACH ROW EXECUTE FUNCTION obs_block_change();
CREATE TRIGGER records_no_truncate BEFORE TRUNCATE ON records EXECUTE FUNCTION obs_block_change();
CREATE TRIGGER anchors_no_update BEFORE UPDATE OR DELETE ON chain_anchors FOR EACH ROW EXECUTE FUNCTION obs_block_change();
