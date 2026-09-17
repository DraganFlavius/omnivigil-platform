-- Strict finding identity: unique (tenant_id, fingerprint) for every status.
-- Lock SECURITY DEFINER claim functions: search_path = pg_catalog, public; EXECUTE to omnivigil_app only.
-- identity_lookup is an RLS policy (SET LOCAL app.identity_lookup), not a SECURITY DEFINER function.

WITH ranked AS (
  SELECT id,
         row_number() OVER (
           PARTITION BY tenant_id, fingerprint
           ORDER BY created_at ASC, id ASC
         ) AS rn
  FROM findings
)
UPDATE findings f
SET fingerprint = encode(digest(f.fingerprint || f.id::text, 'sha256'), 'hex')
FROM ranked r
WHERE f.id = r.id AND r.rn > 1;

DROP INDEX IF EXISTS "findings_tenant_fingerprint_active_key";
DROP INDEX IF EXISTS "findings_tenant_id_fingerprint_idx";
CREATE UNIQUE INDEX IF NOT EXISTS "findings_tenant_id_fingerprint_key"
  ON "findings"("tenant_id", "fingerprint");

CREATE OR REPLACE FUNCTION public.claim_next_scan(p_worker_id text)
RETURNS TABLE(id uuid, tenant_id uuid, created_by uuid, attempts integer)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  RETURN QUERY
  UPDATE public.scans
  SET status = 'running',
      lease_owner = p_worker_id,
      lease_until = pg_catalog.now() + interval '2 minutes',
      heartbeat_at = pg_catalog.now(),
      started_at = COALESCE(scans.started_at, pg_catalog.now()),
      attempts = scans.attempts + 1
  WHERE scans.id = (
    SELECT s.id FROM public.scans s
    WHERE s.status = 'queued'
       OR (s.status = 'running' AND s.lease_until < pg_catalog.now())
    ORDER BY s.priority_weight DESC, s.created_at ASC
    FOR UPDATE SKIP LOCKED
    LIMIT 1
  )
  RETURNING scans.id, scans.tenant_id, scans.created_by, scans.attempts;
END;
$$;

CREATE OR REPLACE FUNCTION public.claim_scan_by_id(p_worker_id text, p_scan_id uuid)
RETURNS TABLE(id uuid, tenant_id uuid, created_by uuid, attempts integer)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  RETURN QUERY
  UPDATE public.scans
  SET status = 'running',
      lease_owner = p_worker_id,
      lease_until = pg_catalog.now() + interval '2 minutes',
      heartbeat_at = pg_catalog.now(),
      started_at = COALESCE(scans.started_at, pg_catalog.now()),
      attempts = scans.attempts + 1
  WHERE scans.id = p_scan_id
    AND (
      scans.status = 'queued'
      OR (scans.status = 'running' AND scans.lease_until < pg_catalog.now())
    )
  RETURNING scans.id, scans.tenant_id, scans.created_by, scans.attempts;
END;
$$;

REVOKE ALL ON FUNCTION public.claim_next_scan(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.claim_scan_by_id(text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.claim_next_scan(text) TO omnivigil_app;
GRANT EXECUTE ON FUNCTION public.claim_scan_by_id(text, uuid) TO omnivigil_app;
