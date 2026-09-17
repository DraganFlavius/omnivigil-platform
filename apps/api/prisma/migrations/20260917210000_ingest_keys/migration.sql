-- HMAC ingest keys for external analysis engines. Secret is AES-GCM enveloped (verify inbound HMAC).

CREATE TABLE "ingest_keys" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "name" VARCHAR(80) NOT NULL DEFAULT 'default',
    "key_prefix" VARCHAR(24) NOT NULL,
    "secret_hash" TEXT NOT NULL,
    "scopes" TEXT[] NOT NULL DEFAULT ARRAY['finding:ingest']::TEXT[],
    "last_used_at" TIMESTAMPTZ(6),
    "revoked_at" TIMESTAMPTZ(6),
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "created_by" UUID NOT NULL,

    CONSTRAINT "ingest_keys_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "ingest_keys_key_prefix_key" ON "ingest_keys"("key_prefix");
CREATE INDEX "ingest_keys_tenant_id_idx" ON "ingest_keys"("tenant_id");

ALTER TABLE "ingest_keys"
  ADD CONSTRAINT "ingest_keys_tenant_id_fkey"
  FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "ingest_keys" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "ingest_keys" FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation ON "ingest_keys";
CREATE POLICY tenant_isolation ON "ingest_keys"
USING (
  tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
)
WITH CHECK (
  tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
);

-- Prefix lookup before withTenant (same pattern as api_keys).
DROP POLICY IF EXISTS identity_lookup ON "ingest_keys";
CREATE POLICY identity_lookup ON "ingest_keys"
FOR SELECT
USING (current_setting('app.identity_lookup', true) = 'on');

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'omnivigil_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON "ingest_keys" TO omnivigil_app;
  END IF;
END $$;
