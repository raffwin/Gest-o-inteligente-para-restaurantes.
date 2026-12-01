-- Execute antes de publicar o index.html atualizado.
-- Os registros antigos continuam disponíveis com a chave fechamento.
DO $migration$
DECLARE
  existing_expression text;
BEGIN
  SELECT pg_get_expr(conbin, conrelid)
    INTO existing_expression
    FROM pg_constraint
   WHERE conrelid = 'public.spreadsheet_checklists'::regclass
     AND conname = 'spreadsheet_checklists_checklist_key_check'
     AND contype = 'c';

  IF existing_expression IS NOT NULL
      AND position('fechamento_casa' in existing_expression) = 0 THEN
    ALTER TABLE public.spreadsheet_checklists
      DROP CONSTRAINT spreadsheet_checklists_checklist_key_check;

    EXECUTE format(
      'ALTER TABLE public.spreadsheet_checklists
       ADD CONSTRAINT spreadsheet_checklists_checklist_key_check
       CHECK ((%s) OR checklist_key IN (%L, %L))',
      existing_expression, 'abertura', 'fechamento_casa'
    );
  END IF;
END;
$migration$;
