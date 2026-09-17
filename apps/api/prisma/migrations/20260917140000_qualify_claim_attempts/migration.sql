-- PL/pgSQL OUT column "attempts" shadowed scans.attempts (42702). Qualify table columns.
CREATE OR REPLACE FUNCTION claim_next_scan(p_worker_id text)
RETURNS TABLE(id uuid, tenant_id uuid, created_by uuid, attempts integer)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  RETURN QUERY
  UPDATE scans
  SET status = 'running',
      lease_owner = p_worker_id,
      lease_until = now() + interval '2 minutes',
      heartbeat_at = now(),
      started_at = COALESCE(scans.started_at, now()),
      attempts = scans.attempts + 1
  WHERE scans.id = (
    SELECT s.id FROM scans s
    WHERE s.status = 'queued'
       OR (s.status = 'running' AND s.lease_until < now())
    ORDER BY s.priority_weight DESC, s.created_at ASC
    FOR UPDATE SKIP LOCKED
    LIMIT 1
  )
  RETURNING scans.id, scans.tenant_id, scans.created_by, scans.attempts;
END;
$$;

CREATE OR REPLACE FUNCTION claim_scan_by_id(p_worker_id text, p_scan_id uuid)
RETURNS TABLE(id uuid, tenant_id uuid, created_by uuid, attempts integer)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  RETURN QUERY
  UPDATE scans
  SET status = 'running',
      lease_owner = p_worker_id,
      lease_until = now() + interval '2 minutes',
      heartbeat_at = now(),
      started_at = COALESCE(scans.started_at, now()),
      attempts = scans.attempts + 1
  WHERE scans.id = p_scan_id
    AND (
      scans.status = 'queued'
      OR (scans.status = 'running' AND scans.lease_until < now())
    )
  RETURNING scans.id, scans.tenant_id, scans.created_by, scans.attempts;
END;
$$;

REVOKE ALL ON FUNCTION claim_next_scan(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION claim_scan_by_id(text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_next_scan(text) TO omnivigil_app;
GRANT EXECUTE ON FUNCTION claim_scan_by_id(text, uuid) TO omnivigil_app;
