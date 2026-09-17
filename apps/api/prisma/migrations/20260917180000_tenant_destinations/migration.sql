-- Owner-only scan delivery destinations. email_disabled until Prompt 15+ (no SMTP).

CREATE TYPE "DestinationType" AS ENUM ('webhook', 'email_disabled');

CREATE TABLE "tenant_destinations" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "type" "DestinationType" NOT NULL,
    "url" VARCHAR(2048) NOT NULL,
    "secret_hash" TEXT NOT NULL,
    "key_prefix" VARCHAR(16) NOT NULL,
    "events" TEXT[] NOT NULL DEFAULT ARRAY['scan.completed', 'finding.regressed']::TEXT[],
    "created_by" UUID NOT NULL,
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "disabled_at" TIMESTAMPTZ(6),

    CONSTRAINT "tenant_destinations_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "tenant_destinations_tenant_id_idx" ON "tenant_destinations"("tenant_id");

CREATE UNIQUE INDEX "tenant_destinations_tenant_id_url_active_key"
  ON "tenant_destinations"("tenant_id", "url")
  WHERE "disabled_at" IS NULL;

ALTER TABLE "tenant_destinations"
  ADD CONSTRAINT "tenant_destinations_tenant_id_fkey"
  FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "tenant_destinations" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "tenant_destinations" FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation ON "tenant_destinations";
CREATE POLICY tenant_isolation ON "tenant_destinations"
USING (
  tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
)
WITH CHECK (
  tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'omnivigil_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON "tenant_destinations" TO omnivigil_app;
  END IF;
END $$;
