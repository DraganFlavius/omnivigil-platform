-- Hardening: finding feedback, compliance mappings, evidence packs, scan priority.

ALTER TABLE "scans" ADD COLUMN IF NOT EXISTS "priority_weight" INTEGER NOT NULL DEFAULT 5;
ALTER TABLE "scans" DROP CONSTRAINT IF EXISTS "scans_priority_weight_range";
ALTER TABLE "scans" ADD CONSTRAINT "scans_priority_weight_range" CHECK ("priority_weight" BETWEEN 1 AND 10);

ALTER TABLE "findings" ADD COLUMN IF NOT EXISTS "compliance_mappings" JSONB NOT NULL DEFAULT '[]'::jsonb;

CREATE TABLE IF NOT EXISTS "finding_feedback" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "finding_id" UUID NOT NULL,
    "actor_user_id" UUID NOT NULL,
    "decision" VARCHAR(32) NOT NULL,
    "note" TEXT,
    "previous_status" "FindingStatus" NOT NULL,
    "previous_confidence" INTEGER NOT NULL,
    "previous_false_positive_probability" INTEGER NOT NULL,
    "training_example" JSONB NOT NULL,
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "finding_feedback_pkey" PRIMARY KEY ("id")
);

CREATE INDEX IF NOT EXISTS "finding_feedback_tenant_id_finding_id_idx" ON "finding_feedback"("tenant_id", "finding_id");
CREATE INDEX IF NOT EXISTS "finding_feedback_tenant_id_created_at_idx" ON "finding_feedback"("tenant_id", "created_at");

ALTER TABLE "finding_feedback" DROP CONSTRAINT IF EXISTS "finding_feedback_tenant_id_fkey";
ALTER TABLE "finding_feedback" ADD CONSTRAINT "finding_feedback_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "finding_feedback" DROP CONSTRAINT IF EXISTS "finding_feedback_finding_id_fkey";
ALTER TABLE "finding_feedback" ADD CONSTRAINT "finding_feedback_finding_id_fkey" FOREIGN KEY ("finding_id") REFERENCES "findings"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

CREATE TABLE IF NOT EXISTS "evidence_packs" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "project_id" UUID NOT NULL,
    "scan_id" UUID,
    "title" VARCHAR(240) NOT NULL,
    "frameworks" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "sha256" VARCHAR(64) NOT NULL,
    "hmac_sha256" VARCHAR(64) NOT NULL,
    "body" BYTEA NOT NULL,
    "byte_length" INTEGER NOT NULL,
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "created_by" UUID,
    CONSTRAINT "evidence_packs_pkey" PRIMARY KEY ("id")
);

CREATE INDEX IF NOT EXISTS "evidence_packs_tenant_id_project_id_idx" ON "evidence_packs"("tenant_id", "project_id");

ALTER TABLE "evidence_packs" DROP CONSTRAINT IF EXISTS "evidence_packs_tenant_id_fkey";
ALTER TABLE "evidence_packs" ADD CONSTRAINT "evidence_packs_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "evidence_packs" DROP CONSTRAINT IF EXISTS "evidence_packs_project_id_fkey";
ALTER TABLE "evidence_packs" ADD CONSTRAINT "evidence_packs_project_id_fkey" FOREIGN KEY ("project_id") REFERENCES "projects"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "evidence_packs" DROP CONSTRAINT IF EXISTS "evidence_packs_scan_id_fkey";
ALTER TABLE "evidence_packs" ADD CONSTRAINT "evidence_packs_scan_id_fkey" FOREIGN KEY ("scan_id") REFERENCES "scans"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

DO $$
DECLARE
  tbl TEXT;
BEGIN
  FOREACH tbl IN ARRAY ARRAY['finding_feedback', 'evidence_packs']
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
    EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', tbl);
    EXECUTE format(
      'CREATE POLICY tenant_isolation ON %I USING (
         tenant_id = NULLIF(current_setting(''app.current_tenant_id'', true), '''')::uuid
       )',
      tbl
    );
  END LOOP;
END $$;
