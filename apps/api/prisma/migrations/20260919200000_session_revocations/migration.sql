-- JWT session revocation list. PK lookup by jti only (no full-table scan on auth).
-- Later job: DELETE FROM session_revocations WHERE expires_at < now();

CREATE TABLE "session_revocations" (
    "jti" UUID NOT NULL,
    "user_id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "revoked_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expires_at" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "session_revocations_pkey" PRIMARY KEY ("jti")
);

CREATE INDEX "session_revocations_expires_at_idx" ON "session_revocations"("expires_at");
CREATE INDEX "session_revocations_tenant_id_idx" ON "session_revocations"("tenant_id");

ALTER TABLE "session_revocations"
  ADD CONSTRAINT "session_revocations_tenant_id_fkey"
  FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "session_revocations" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "session_revocations" FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation ON "session_revocations";
CREATE POLICY tenant_isolation ON "session_revocations"
USING (
  tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
)
WITH CHECK (
  tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'omnivigil_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON "session_revocations" TO omnivigil_app;
  END IF;
END $$;
