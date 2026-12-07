-- 0.6.0: forwarding of the audit trail to SIEM and log-collection tools (Splunk, Datadog, Sumo Logic, IBM QRadar,
-- Elastic, syslog, webhook). One row per destination; all destinations are off until an administrator turns them on.
-- cursor_seq is the highest record seq delivered (or deliberately skipped) for that destination; delivery is at least once.
-- Credentials are kept in "secrets" encrypted with the server master key; they are never returned by the API or logged.
CREATE TABLE IF NOT EXISTS forward_destinations (
  id               TEXT PRIMARY KEY CHECK (id IN ('splunk','datadog','sumo','qradar','elastic','syslog','webhook')),
  enabled          BOOLEAN NOT NULL DEFAULT false,
  config           JSONB NOT NULL DEFAULT '{}'::jsonb,
  secrets          TEXT,
  cursor_seq       BIGINT NOT NULL DEFAULT 0,
  sent_total       BIGINT NOT NULL DEFAULT 0,
  batches_total    BIGINT NOT NULL DEFAULT 0,
  last_success_at  TIMESTAMPTZ,
  last_error       TEXT,
  last_error_at    TIMESTAMPTZ,
  failing_since    TIMESTAMPTZ,
  failures         INTEGER NOT NULL DEFAULT 0,
  next_attempt_at  TIMESTAMPTZ,
  last_test        JSONB,
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_by       TEXT
);
