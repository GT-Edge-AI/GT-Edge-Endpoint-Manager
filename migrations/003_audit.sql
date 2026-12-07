-- Observability and Audit Server: conversation turns, model and actor columns, hash version 2.
-- New plain (searchable) columns. Conversation text itself stays inside the encrypted "data" payload.
ALTER TABLE records ADD COLUMN actor           TEXT;      -- user the action or conversation belongs to (email / username on the Desktop app)
ALTER TABLE records ADD COLUMN model           TEXT;      -- model id used for a conversation turn / model change
ALTER TABLE records ADD COLUMN provider        TEXT;      -- model provider / original publisher, e.g. Meta, Mistral, Google, OpenAI
ALTER TABLE records ADD COLUMN conversation_id TEXT;      -- groups the turns of one conversation
ALTER TABLE records ADD COLUMN hv              SMALLINT NOT NULL DEFAULT 1;   -- hash version: 1 = 0.1.0 format, 2 = includes the four columns above

ALTER TABLE records DROP CONSTRAINT records_type_check;
ALTER TABLE records ADD CONSTRAINT records_type_check CHECK (type IN ('log','event','metric','system','admin','conversation'));

CREATE INDEX records_conv   ON records (conversation_id) WHERE conversation_id IS NOT NULL;
CREATE INDEX records_actor  ON records (actor)           WHERE actor IS NOT NULL;
CREATE INDEX records_model  ON records (model, provider) WHERE model IS NOT NULL;

ALTER TABLE admin_sessions DROP CONSTRAINT admin_sessions_role_check;
ALTER TABLE admin_sessions ADD CONSTRAINT admin_sessions_role_check CHECK (role IN ('admin','auditor','security'));
