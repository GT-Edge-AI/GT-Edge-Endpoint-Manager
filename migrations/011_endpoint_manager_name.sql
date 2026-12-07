-- GT Edge Endpoint Manager 0.6.5: the product is renamed from GT Log Server. Only the text of the append-only guard's
-- error message changes; its logic, the triggers and all data are unchanged.
CREATE OR REPLACE FUNCTION obs_block_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' AND TG_TABLE_NAME = 'records' AND current_setting('obs.allow_purge', true) = 'on' THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'GT Edge Endpoint Manager: % on % is not allowed (append-only audit trail)', TG_OP, TG_TABLE_NAME;
END $$;
