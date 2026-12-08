-- 0.6.6: the latest offline backlog a host reported (count, drain rate, ETA, growing). History is kept as ordinary metrics (backlog_count, drain_rate_eps, backlog_eta_seconds).
ALTER TABLE devices ADD COLUMN IF NOT EXISTS backlog JSONB;
