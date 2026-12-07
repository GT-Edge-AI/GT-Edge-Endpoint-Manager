-- GT Log Server 0.5.0: the product was renamed from GT Edge Observability and Audit Server. Only the text of the
-- append-only guard's error message changes; its logic, the triggers and all data are unchanged.
CREATE OR REPLACE FUNCTION obs_block_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' AND TG_TABLE_NAME = 'records' AND current_setting('obs.allow_purge', true) = 'on' THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'GT Log Server: % on % is not allowed (append-only audit trail)', TG_OP, TG_TABLE_NAME;
END $$;
