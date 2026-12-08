-- 0.6.6: required and locked sending (docs/DESKTOP_CONFIG.md 4.1). The enrollment answer repeats what the config says.
ALTER TABLE enrollment_tokens ADD COLUMN IF NOT EXISTS send JSONB;
