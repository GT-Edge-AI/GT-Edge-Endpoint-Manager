-- 0.6.7: Ask the logs (admin chatbot). One provider setting; the API key (if any) is encrypted with the master key.
CREATE TABLE IF NOT EXISTS log_chat_config (
  id INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  provider TEXT NOT NULL DEFAULT 'off' CHECK (provider IN ('off','external','lan','local')),
  api_style TEXT NOT NULL DEFAULT 'openai' CHECK (api_style IN ('openai','ollama')),
  base_url TEXT, model TEXT, key_enc TEXT, key_last4 TEXT,
  daily_limit INTEGER, max_rows INTEGER,
  updated_at TIMESTAMPTZ, updated_by TEXT
);
CREATE TABLE IF NOT EXISTS log_chat_usage (day DATE NOT NULL, subject TEXT NOT NULL, questions INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (day, subject));
