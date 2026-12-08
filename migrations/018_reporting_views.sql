-- 0.6.7 (Tom, Dec 8 12:49 AM): Postgres connector for BI and reporting tools. A separate "reporting" schema holds curated,
-- read-only views. Connector roles (made by an administrator in the console) get SELECT on these views only: never on the
-- tables themselves, never on users, sessions, API keys, settings, secrets, keys or forwarding credentials.
-- Record payloads (message text, prompts, responses, system snapshots) are encrypted by the server and are not in the views;
-- the views carry the metadata columns the server stores in plain form.
CREATE SCHEMA IF NOT EXISTS reporting;
CREATE OR REPLACE VIEW reporting.records AS
  SELECT seq, id AS record_id, device_id, type, ts, received_at, level, kind, name, value, actor, model, provider, conversation_id, hash
  FROM public.records;
CREATE OR REPLACE VIEW reporting.conversations AS
  SELECT seq, record_id, device_id, ts, received_at, actor, model, provider, conversation_id FROM reporting.records WHERE type = 'conversation';
CREATE OR REPLACE VIEW reporting.events AS
  SELECT seq, record_id, device_id, ts, received_at, kind, name AS event_name, actor, model, provider FROM reporting.records WHERE type = 'event';
CREATE OR REPLACE VIEW reporting.web_activity AS
  SELECT seq, record_id, device_id, ts, actor, name AS site FROM reporting.records WHERE type = 'event' AND kind = 'web_resource_view';
CREATE OR REPLACE VIEW reporting.metrics AS
  SELECT seq, record_id, device_id, ts, name AS metric, value FROM reporting.records WHERE type = 'metric';
CREATE OR REPLACE VIEW reporting.logs AS
  SELECT seq, record_id, device_id, ts, level, name AS source FROM reporting.records WHERE type = 'log';
CREATE OR REPLACE VIEW reporting.admin_audit AS
  SELECT seq, record_id, ts, actor, kind AS action FROM reporting.records WHERE type = 'admin';
CREATE OR REPLACE VIEW reporting.hosts AS
  SELECT id AS device_id, name, hostname, platform, arch, os, app_name, app_version, edition, first_seen, last_seen, last_ip AS wan_ip_seen,
         wan_ip_reported, data_mode, data_country, moved_to_eu_at, eu_rejected
  FROM public.devices;
CREATE OR REPLACE VIEW reporting.host_ip_history AS
  SELECT device_id, ts, source, ip, prev_ip FROM public.device_ip_history;
CREATE TABLE IF NOT EXISTS pg_connector_roles (
  role_name   TEXT PRIMARY KEY,
  label       TEXT NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  created_by  TEXT NOT NULL,
  rotated_at  TIMESTAMPTZ,
  rotated_by  TEXT,
  revoked_at  TIMESTAMPTZ,
  revoked_by  TEXT
);
