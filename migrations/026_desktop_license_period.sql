-- 0.6.7.4 (Tom, Dec 9 2026 9:54 AM): a Desktop config carries the license period of the Desktop app it sets up:
-- a start date, an end date, "Enforce hard stop" and "Give a 30 day grace period". The old "Valid for" (1, 7 or 30 days)
-- becomes start = the day the config was made and end = the day it expired. Hard stop is off for existing configs, so no
-- Desktop already in the field is stopped by this upgrade. The numbering (026) leaves room for the 0.6.8 line's 021-025.
ALTER TABLE enrollment_tokens ADD COLUMN IF NOT EXISTS start_date DATE;
ALTER TABLE enrollment_tokens ADD COLUMN IF NOT EXISTS end_date DATE;
ALTER TABLE enrollment_tokens ADD COLUMN IF NOT EXISTS hard_stop BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE enrollment_tokens ADD COLUMN IF NOT EXISTS grace_days INTEGER NOT NULL DEFAULT 0;
ALTER TABLE enrollment_tokens ADD COLUMN IF NOT EXISTS period_issued_at TIMESTAMPTZ;
UPDATE enrollment_tokens SET start_date = (created_at AT TIME ZONE 'UTC')::date WHERE start_date IS NULL;
UPDATE enrollment_tokens SET end_date = GREATEST((expires_at AT TIME ZONE 'UTC')::date, start_date) WHERE end_date IS NULL;
-- the signed license period the enrolled Desktop gets on enrollment, every log push and every profile sync
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS license_period JSONB;
