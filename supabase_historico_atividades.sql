BEGIN;

CREATE TABLE IF NOT EXISTS public.operatto_activity_log (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  actor_email text,
  source_table text NOT NULL,
  action text NOT NULL CHECK (action IN ('INSERT', 'UPDATE', 'DELETE')),
  detail text,
  record_key jsonb
);

ALTER TABLE public.operatto_activity_log ADD COLUMN IF NOT EXISTS record_key jsonb;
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
  record_key jsonb;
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
  SELECT jsonb_object_agg(attribute.attname, record_data -> attribute.attname)
  INTO record_key
  FROM pg_index AS idx
  CROSS JOIN unnest(idx.indkey) WITH ORDINALITY AS key_column(attnum, position)
  JOIN pg_attribute AS attribute ON attribute.attrelid = idx.indrelid
    AND attribute.attnum = key_column.attnum AND key_column.position <= idx.indnkeyatts
  WHERE idx.indrelid = TG_RELID AND idx.indisprimary;

  INSERT INTO public.operatto_activity_log (actor_email, source_table, action, detail, record_key)
  VALUES (
    auth.jwt() ->> 'email', TG_TABLE_NAME, TG_OP,
    left(coalesce(record_data ->> 'checklist_key', record_data ->> 'product_name',
      record_data ->> 'equipment_name', record_data ->> 'category'), 160), record_key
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

CREATE OR REPLACE FUNCTION public.operatto_can_review_activity()
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ''
AS $$
  SELECT auth.uid() IS NOT NULL AND (
    public.platform_is_owner() IS TRUE OR EXISTS (
      SELECT 1 FROM auth.users AS account
      WHERE account.id = auth.uid() AND account.email_confirmed_at IS NOT NULL
        AND lower(account.email) IN ('rafaelromulo322@gmail.com', 'antoniomarinho3112@gmail.com')
    )
  );
$$;

REVOKE ALL ON FUNCTION public.operatto_can_review_activity() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.operatto_can_review_activity() TO authenticated;

CREATE OR REPLACE FUNCTION public.operatto_review_users(p_offset integer DEFAULT 0)
RETURNS TABLE (email text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ''
AS $$
BEGIN
  IF NOT public.operatto_can_review_activity() THEN
    RAISE EXCEPTION 'Acesso restrito' USING ERRCODE = '42501';
  END IF;
  RETURN QUERY SELECT account.email::text FROM auth.users AS account
    ORDER BY lower(account.email), account.id LIMIT 101 OFFSET greatest(0, p_offset);
END;
$$;

REVOKE ALL ON FUNCTION public.operatto_review_users(integer) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.operatto_review_users(integer) TO authenticated;

CREATE OR REPLACE FUNCTION public.operatto_owner_activity(p_before_id text DEFAULT NULL)
RETURNS TABLE (event_id text, occurred_at timestamptz, actor_email text, source_table text, action text, detail text)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF NOT public.operatto_can_review_activity() THEN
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

CREATE OR REPLACE FUNCTION public.operatto_review_activity_record(
  p_event_id text, p_patch jsonb DEFAULT NULL, p_original jsonb DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $$
DECLARE
  event public.operatto_activity_log%ROWTYPE;
  target_table regclass;
  key_predicate text;
  editable_columns text[];
  current_values jsonb;
  assignments text;
  affected integer;
BEGIN
  IF NOT public.operatto_can_review_activity() THEN
    RAISE EXCEPTION 'Acesso restrito' USING ERRCODE = '42501';
  END IF;

  SELECT * INTO event FROM public.operatto_activity_log WHERE id = p_event_id::bigint;
  IF NOT FOUND OR event.action = 'DELETE' OR event.record_key IS NULL THEN
    RETURN NULL;
  END IF;

  editable_columns := CASE event.source_table
    WHEN 'products' THEN ARRAY['name', 'category', 'unit', 'min_stock']
    WHEN 'movements' THEN ARRAY['quantity', 'employee', 'note', 'notes']
    WHEN 'settings' THEN ARRAY['target_factor']
    WHEN 'equipment' THEN ARRAY['name', 'category', 'min_temp', 'max_temp']
    WHEN 'temperature_readings' THEN ARRAY['temperature', 'employee', 'note', 'notes']
    WHEN 'equipment_temperature_monthly' THEN ARRAY['temperature', 'responsible', 'status', 'notes']
    WHEN 'cleaning_checklists' THEN ARRAY['items', 'responsible', 'notes']
    WHEN 'cleaning_monthly_responsibles' THEN ARRAY['responsible', 'daily', 'weekly', 'monthly']
    WHEN 'spreadsheet_checklists' THEN ARRAY['responsible', 'responses']
    WHEN 'cooking_records' THEN ARRAY['product', 'condition', 'temperature', 'status', 'responsible', 'notes']
    WHEN 'cooking_days' THEN ARRAY['finalized_by', 'notes']
    WHEN 'oil_checks' THEN ARRAY['smoke', 'residue', 'oil_change', 'responsible', 'notes']
    WHEN 'grease_trap_cleanings' THEN ARRAY['checks', 'responsible', 'notes']
    WHEN 'sauce_count_sessions' THEN ARRAY['items', 'responsible', 'notes']
    WHEN 'stock_quote_sessions' THEN ARRAY['items', 'responsible', 'notes']
    WHEN 'preventive_maintenance_logs' THEN ARRAY['entries', 'responsible', 'notes']
    WHEN 'raw_material_receipts' THEN ARRAY['items', 'responsible', 'notes']
    ELSE ARRAY[]::text[]
  END;
  IF cardinality(editable_columns) = 0 THEN RETURN NULL; END IF;

  target_table := to_regclass(format('public.%I', event.source_table));
  IF target_table IS NULL THEN RETURN NULL; END IF;
  SELECT string_agg(format('record.%1$I = record_key.%1$I', key.name), ' AND ')
    INTO key_predicate FROM jsonb_object_keys(event.record_key) AS key(name);
  IF key_predicate IS NULL THEN RETURN NULL; END IF;

  EXECUTE format(
    'SELECT to_jsonb(record) FROM %1$s AS record
     CROSS JOIN jsonb_populate_record(NULL::%1$s, $1) AS record_key
     WHERE %2$s %3$s',
    target_table, key_predicate, CASE WHEN p_patch IS NULL THEN '' ELSE 'FOR UPDATE OF record' END
  ) INTO current_values USING event.record_key;
  IF current_values IS NULL THEN RETURN NULL; END IF;

  SELECT coalesce(jsonb_object_agg(field.key, field.value), '{}'::jsonb)
  INTO current_values FROM jsonb_each(current_values) AS field
  WHERE field.key = ANY(editable_columns) AND NOT (event.record_key ? field.key);

  IF p_patch IS NULL THEN RETURN current_values; END IF;
  IF p_original IS DISTINCT FROM current_values THEN
    RAISE EXCEPTION 'O registro foi alterado. Abra novamente antes de salvar.' USING ERRCODE = '40001';
  END IF;
  IF jsonb_typeof(p_patch) <> 'object' OR p_patch = '{}'::jsonb THEN
    RAISE EXCEPTION 'Informe os campos que deseja editar' USING ERRCODE = '22023';
  END IF;
  IF EXISTS (
    SELECT 1 FROM jsonb_object_keys(p_patch) AS field(name) WHERE NOT (current_values ? field.name)
  ) THEN
    RAISE EXCEPTION 'Há campos que não podem ser editados' USING ERRCODE = '22023';
  END IF;

  IF EXISTS (
    SELECT 1 FROM jsonb_each(p_patch) AS field
    WHERE jsonb_typeof(current_values -> field.key) <> 'null'
      AND jsonb_typeof(field.value) IS DISTINCT FROM jsonb_typeof(current_values -> field.key)
  ) THEN
    RAISE EXCEPTION 'Mantenha o tipo dos dados dos campos editados' USING ERRCODE = '22023';
  END IF;

  SELECT string_agg(format('%1$I = changes.%1$I', field.name), ', ')
  INTO assignments FROM jsonb_object_keys(p_patch) AS field(name);
  IF EXISTS (
    SELECT 1 FROM pg_attribute
    WHERE attrelid = target_table AND attname = 'updated_at' AND NOT attisdropped
      AND atttypid IN ('timestamp'::regtype, 'timestamptz'::regtype)
      AND attgenerated = '' AND NOT (event.record_key ? 'updated_at')
  ) THEN
    assignments := assignments || ', updated_at = clock_timestamp()';
  END IF;
  EXECUTE format(
    'UPDATE %1$s AS record SET %2$s
     FROM jsonb_populate_record(NULL::%1$s, $1) AS record_key,
          jsonb_populate_record(NULL::%1$s, $2) AS changes
     WHERE %3$s', target_table, assignments, key_predicate
  ) USING event.record_key, p_patch;
  GET DIAGNOSTICS affected = ROW_COUNT;
  IF affected <> 1 THEN RAISE EXCEPTION 'Registro indisponível' USING ERRCODE = '40001'; END IF;
  RETURN current_values || p_patch;
END;
$$;

REVOKE ALL ON FUNCTION public.operatto_review_activity_record(text, jsonb, jsonb) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.operatto_review_activity_record(text, jsonb, jsonb) TO authenticated;

COMMIT;
