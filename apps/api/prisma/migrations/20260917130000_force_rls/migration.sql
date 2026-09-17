-- FORCE RLS on every tenant-scoped table. Production DATABASE_URL MUST use role omnivigil_app (NOBYPASSRLS), not the table owner.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'omnivigil_app') THEN
    CREATE ROLE omnivigil_app;
  END IF;
END $$;
ALTER ROLE omnivigil_app NOBYPASSRLS NOINHERIT;

GRANT USAGE ON SCHEMA public TO omnivigil_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO omnivigil_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO omnivigil_app;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO omnivigil_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO omnivigil_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO omnivigil_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT EXECUTE ON FUNCTIONS TO omnivigil_app;

DO $$
DECLARE
  tbl TEXT;
BEGIN
  FOREACH tbl IN ARRAY ARRAY[
    'users',
    'tenant_memberships',
    'api_keys',
    'projects',
    'assets',
    'scans',
    'findings',
    'attack_paths',
    'reports',
    'remediations',
    'workflow_runs',
    'audit_events',
    'notification_channels',
    'alerts',
    'git_webhook_endpoints',
    'on_chain_watches',
    'finding_feedback',
    'evidence_packs'
  ]
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
    EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', tbl);
    EXECUTE format('DROP POLICY IF EXISTS identity_lookup ON %I', tbl);
    EXECUTE format(
      'CREATE POLICY tenant_isolation ON %I USING (
         tenant_id = NULLIF(current_setting(''app.current_tenant_id'', true), '''')::uuid
       ) WITH CHECK (
         tenant_id = NULLIF(current_setting(''app.current_tenant_id'', true), '''')::uuid
       )',
      tbl
    );
  END LOOP;
END $$;

-- Users remain visible in tenants they belong to (default tenant_id is not the only membership).
DROP POLICY IF EXISTS tenant_isolation ON users;
CREATE POLICY tenant_isolation ON users
USING (
  tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
  OR EXISTS (
    SELECT 1 FROM tenant_memberships m
    WHERE m.user_id = users.id
      AND m.tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
  )
)
WITH CHECK (
  tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
);

-- Pre-tenant identity resolution (login, API keys). SET LOCAL app.identity_lookup = 'on'.
CREATE POLICY identity_lookup ON users
FOR SELECT
USING (current_setting('app.identity_lookup', true) = 'on');

CREATE POLICY identity_lookup ON api_keys
FOR SELECT
USING (current_setting('app.identity_lookup', true) = 'on');

DROP POLICY IF EXISTS tenant_isolation ON tenant_memberships;
CREATE POLICY tenant_isolation ON tenant_memberships
USING (
  tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
  OR user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
  OR current_setting('app.identity_lookup', true) = 'on'
)
WITH CHECK (
  tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
);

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
      started_at = COALESCE(started_at, now()),
      attempts = attempts + 1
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
      started_at = COALESCE(started_at, now()),
      attempts = attempts + 1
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

COMMENT ON ROLE omnivigil_app IS 'Application DML role. NOBYPASSRLS. Production DATABASE_URL must use a LOGIN role that inherits omnivigil_app, not the table owner.';
