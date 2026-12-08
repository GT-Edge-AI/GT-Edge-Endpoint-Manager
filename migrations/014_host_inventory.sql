-- 0.6.7: hardware inventory (make, model, serial, ...; encrypted like system snapshots) and the latest telemetry (CPU, RAM, disks, temperatures) per host
ALTER TABLE devices ADD COLUMN IF NOT EXISTS inventory TEXT;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS telemetry JSONB;
