-- Skip watches for suspended/disabled tenants (Prompt 33).
CREATE OR REPLACE FUNCTION public.claim_due_watches(p_limit integer)
RETURNS TABLE(
  id uuid,
  tenant_id uuid,
  project_id uuid,
  asset_id uuid,
  cadence text,
  created_by uuid,
  next_run_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  RETURN QUERY
  UPDATE public.watches AS w
  SET next_run_at = CASE w.cadence
        WHEN 'hourly' THEN pg_catalog.now() + interval '1 hour'
        WHEN 'daily' THEN pg_catalog.now() + interval '1 day'
        WHEN 'weekly' THEN pg_catalog.now() + interval '7 days'
      END
  FROM (
    SELECT s.id
    FROM public.watches s
    INNER JOIN public.tenants t ON t.id = s.tenant_id
    WHERE s.disabled_at IS NULL
      AND s.next_run_at <= pg_catalog.now()
      AND t.deleted_at IS NULL
      AND t.status = 'active'
    ORDER BY s.next_run_at ASC
    FOR UPDATE OF s SKIP LOCKED
    LIMIT GREATEST(1, LEAST(COALESCE(p_limit, 10), 50))
  ) AS due
  WHERE w.id = due.id
  RETURNING w.id, w.tenant_id, w.project_id, w.asset_id, w.cadence::text, w.created_by, w.next_run_at;
END;
$$;

REVOKE ALL ON FUNCTION public.claim_due_watches(integer) FROM PUBLIC;
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'omnivigil_app') THEN
    GRANT EXECUTE ON FUNCTION public.claim_due_watches(integer) TO omnivigil_app;
  END IF;
END $$;
