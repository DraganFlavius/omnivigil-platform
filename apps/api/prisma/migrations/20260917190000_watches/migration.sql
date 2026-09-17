-- Scheduled owner watches. Worker claims due rows with SKIP LOCKED and enqueues scans.

CREATE TYPE "WatchCadence" AS ENUM ('hourly', 'daily', 'weekly');

CREATE TABLE "watches" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "project_id" UUID NOT NULL,
    "asset_id" UUID,
    "cadence" "WatchCadence" NOT NULL,
    "next_run_at" TIMESTAMPTZ(6) NOT NULL,
    "last_scan_id" UUID,
    "last_status" VARCHAR(64),
    "created_by" UUID NOT NULL,
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "disabled_at" TIMESTAMPTZ(6),

    CONSTRAINT "watches_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "watches_tenant_id_next_run_at_idx" ON "watches"("tenant_id", "next_run_at");
CREATE INDEX "watches_tenant_id_project_id_idx" ON "watches"("tenant_id", "project_id");

CREATE UNIQUE INDEX "watches_tenant_project_asset_active_key"
  ON "watches"("tenant_id", "project_id", (COALESCE("asset_id", '00000000-0000-0000-0000-000000000000'::uuid)))
  WHERE "disabled_at" IS NULL;

ALTER TABLE "watches"
  ADD CONSTRAINT "watches_tenant_id_fkey"
  FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "watches"
  ADD CONSTRAINT "watches_project_id_fkey"
  FOREIGN KEY ("project_id") REFERENCES "projects"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "watches"
  ADD CONSTRAINT "watches_asset_id_fkey"
  FOREIGN KEY ("asset_id") REFERENCES "assets"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "watches" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "watches" FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation ON "watches";
CREATE POLICY tenant_isolation ON "watches"
USING (
  tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
)
WITH CHECK (
  tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'omnivigil_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON "watches" TO omnivigil_app;
  END IF;
END $$;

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
    WHERE s.disabled_at IS NULL
      AND s.next_run_at <= pg_catalog.now()
    ORDER BY s.next_run_at ASC
    FOR UPDATE SKIP LOCKED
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
