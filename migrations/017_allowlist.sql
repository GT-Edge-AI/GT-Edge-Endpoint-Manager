-- 0.6.7: model and inference provider allow list carried by a Desktop config made without an endpoint profile
-- (configs with a profile take it from the profile). NULL = off, the same as every config made before 0.6.7.
ALTER TABLE enrollment_tokens ADD COLUMN IF NOT EXISTS allow JSONB;
