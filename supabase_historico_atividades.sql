BEGIN;

CREATE TABLE IF NOT EXISTS public.operatto_activity_log (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  actor_email text,
  source_table text NOT NULL,
  action text NOT NULL CHECK (action IN ('INSERT', 'UPDATE', 'DELETE')),
  detail text
);

ALTER TABLE public.operatto_activity_log ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.operatto_activity_log FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public.operatto_capture_activity()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  record_data jsonb;
BEGIN
  IF auth.uid() IS NULL THEN
    RETURN NULL;
  END IF;
  IF TG_OP = 'UPDATE' AND to_jsonb(OLD) = to_jsonb(NEW) THEN
    RETURN NULL;
  END IF;
  IF TG_OP = 'DELETE' THEN
    record_data := to_jsonb(OLD);
  ELSE
    record_data := to_jsonb(NEW);
  END IF;

  IF nullif(record_data ->> 'shared_copy_source_user_id', '') IS NOT NULL THEN
    RETURN NULL;
  END IF;
  INSERT INTO public.operatto_activity_log (actor_email, source_table, action, detail)
  VALUES (
    auth.jwt() ->> 'email', TG_TABLE_NAME, TG_OP,
    left(coalesce(record_data ->> 'checklist_key', record_data ->> 'product_name',
      record_data ->> 'equipment_name', record_data ->> 'category'), 160)
  );
  RETURN NULL;
END;
$$;

REVOKE ALL ON FUNCTION public.operatto_capture_activity() FROM PUBLIC, anon, authenticated;

DO $$
DECLARE
  table_name text;
BEGIN
  FOREACH table_name IN ARRAY ARRAY[
    'products', 'movements', 'settings', 'equipment', 'temperature_readings',
    'equipment_temperature_monthly', 'cleaning_checklists', 'cleaning_monthly_responsibles',
    'spreadsheet_checklists', 'cooking_records', 'cooking_days', 'oil_checks',
    'grease_trap_cleanings', 'sauce_count_sessions', 'stock_quote_sessions',
    'preventive_maintenance_logs', 'raw_material_receipts'
  ] LOOP
    IF to_regclass(format('public.%I', table_name)) IS NOT NULL THEN
      EXECUTE format('DROP TRIGGER IF EXISTS operatto_capture_activity ON public.%I', table_name);
      EXECUTE format(
        'CREATE TRIGGER operatto_capture_activity AFTER INSERT OR UPDATE OR DELETE ON public.%I
         FOR EACH ROW EXECUTE FUNCTION public.operatto_capture_activity()', table_name
      );
    END IF;
  END LOOP;
END;
$$;

CREATE OR REPLACE FUNCTION public.operatto_owner_activity(p_before_id text DEFAULT NULL)
RETURNS TABLE (event_id text, occurred_at timestamptz, actor_email text, source_table text, action text, detail text)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF auth.uid() IS NULL OR public.platform_is_owner() IS DISTINCT FROM TRUE THEN
    RAISE EXCEPTION 'Acesso restrito à conta proprietária' USING ERRCODE = '42501';
  END IF;
  RETURN QUERY
  SELECT log.id::text, log.occurred_at, log.actor_email, log.source_table, log.action, log.detail
  FROM public.operatto_activity_log AS log
  WHERE p_before_id IS NULL OR log.id < p_before_id::bigint
  ORDER BY log.id DESC
  LIMIT 51;
END;
$$;

REVOKE ALL ON FUNCTION public.operatto_owner_activity(text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.operatto_owner_activity(text) TO authenticated;

COMMIT;
