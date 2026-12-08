-- 0.6.7: WAN IP history per host, the host's reported data mode and country, and EU mode (EU_MODE_CONTRACT.md)
CREATE TABLE IF NOT EXISTS device_ip_history (
  id BIGSERIAL PRIMARY KEY,
  device_id TEXT NOT NULL,
  ts TIMESTAMPTZ NOT NULL DEFAULT now(),
  source TEXT NOT NULL,          -- 'em' (seen by this server) or 'host' (reported by the Desktop)
  ip TEXT NOT NULL,
  prev_ip TEXT
);
CREATE INDEX IF NOT EXISTS device_ip_history_dev ON device_ip_history (device_id, ts DESC);
ALTER TABLE devices ADD COLUMN IF NOT EXISTS wan_ip_reported TEXT;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS wan_ip_source TEXT;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS data_mode TEXT;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS data_country TEXT;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS moved_to_eu_at TIMESTAMPTZ;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS eu_rejected INTEGER NOT NULL DEFAULT 0;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS eu_last_rejected_at TIMESTAMPTZ;
