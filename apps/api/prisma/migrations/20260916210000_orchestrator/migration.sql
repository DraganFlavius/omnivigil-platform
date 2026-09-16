-- Orchestrator, correlation, reporting, audit, alerts, webhooks, on-chain watches.

ALTER TYPE "ScanEngine" ADD VALUE IF NOT EXISTS 'orchestrated';
ALTER TYPE "ReportFormat" ADD VALUE IF NOT EXISTS 'sarif';
ALTER TYPE "ReportFormat" ADD VALUE IF NOT EXISTS 'csv';

DO $$ BEGIN
  CREATE TYPE "WorkflowTrigger" AS ENUM ('api', 'git_push', 'git_pr', 'schedule', 'onchain');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
  CREATE TYPE "AlertChannel" AS ENUM ('webhook', 'slack', 'pagerduty');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

ALTER TABLE "tenants" ADD COLUMN IF NOT EXISTS "retention_days" INTEGER NOT NULL DEFAULT 365;
ALTER TABLE "tenants" ADD COLUMN IF NOT EXISTS "sso_config" JSONB;

ALTER TABLE "scans" ADD COLUMN IF NOT EXISTS "trigger" "WorkflowTrigger" NOT NULL DEFAULT 'api';

ALTER TABLE "findings" ADD COLUMN IF NOT EXISTS "exploitability" INTEGER NOT NULL DEFAULT 5;
ALTER TABLE "findings" ADD COLUMN IF NOT EXISTS "impact_score" INTEGER NOT NULL DEFAULT 5;
ALTER TABLE "findings" ADD COLUMN IF NOT EXISTS "asset_criticality" INTEGER NOT NULL DEFAULT 5;
ALTER TABLE "findings" ADD COLUMN IF NOT EXISTS "priority_score" INTEGER NOT NULL DEFAULT 13;
ALTER TABLE "findings" ADD COLUMN IF NOT EXISTS "owner_action" TEXT NOT NULL DEFAULT '';
ALTER TABLE "findings" ADD COLUMN IF NOT EXISTS "patch_snippet" TEXT;
ALTER TABLE "findings" ADD COLUMN IF NOT EXISTS "cluster_key" TEXT;

ALTER TABLE "findings" DROP CONSTRAINT IF EXISTS "findings_exploitability_range";
ALTER TABLE "findings" ADD CONSTRAINT "findings_exploitability_range" CHECK ("exploitability" BETWEEN 1 AND 10);
ALTER TABLE "findings" DROP CONSTRAINT IF EXISTS "findings_impact_score_range";
ALTER TABLE "findings" ADD CONSTRAINT "findings_impact_score_range" CHECK ("impact_score" BETWEEN 1 AND 10);
ALTER TABLE "findings" DROP CONSTRAINT IF EXISTS "findings_asset_criticality_range";
ALTER TABLE "findings" ADD CONSTRAINT "findings_asset_criticality_range" CHECK ("asset_criticality" BETWEEN 1 AND 10);
ALTER TABLE "findings" DROP CONSTRAINT IF EXISTS "findings_priority_score_range";
ALTER TABLE "findings" ADD CONSTRAINT "findings_priority_score_range" CHECK ("priority_score" BETWEEN 0 AND 100);

ALTER TABLE "reports" ADD COLUMN IF NOT EXISTS "body" TEXT;

CREATE TABLE IF NOT EXISTS "workflow_runs" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "project_id" UUID NOT NULL,
    "scan_id" UUID NOT NULL,
    "trigger" "WorkflowTrigger" NOT NULL,
    "status" "ScanStatus" NOT NULL DEFAULT 'queued',
    "stages" JSONB NOT NULL,
    "error_message" TEXT,
    "started_at" TIMESTAMPTZ(6),
    "completed_at" TIMESTAMPTZ(6),
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "created_by" UUID,
    CONSTRAINT "workflow_runs_pkey" PRIMARY KEY ("id")
);

CREATE INDEX IF NOT EXISTS "workflow_runs_tenant_id_scan_id_idx" ON "workflow_runs"("tenant_id", "scan_id");

CREATE TABLE IF NOT EXISTS "audit_events" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "actor_user_id" UUID,
    "action" VARCHAR(64) NOT NULL,
    "entity_type" VARCHAR(64) NOT NULL,
    "entity_id" UUID,
    "metadata" JSONB NOT NULL,
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "audit_events_pkey" PRIMARY KEY ("id")
);

CREATE INDEX IF NOT EXISTS "audit_events_tenant_id_created_at_idx" ON "audit_events"("tenant_id", "created_at");
CREATE INDEX IF NOT EXISTS "audit_events_tenant_id_action_idx" ON "audit_events"("tenant_id", "action");

CREATE TABLE IF NOT EXISTS "notification_channels" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "name" VARCHAR(80) NOT NULL,
    "channel" "AlertChannel" NOT NULL,
    "target_url" TEXT NOT NULL,
    "enabled" BOOLEAN NOT NULL DEFAULT TRUE,
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(6) NOT NULL,
    "created_by" UUID,
    "updated_by" UUID,
    CONSTRAINT "notification_channels_pkey" PRIMARY KEY ("id")
);

CREATE INDEX IF NOT EXISTS "notification_channels_tenant_id_idx" ON "notification_channels"("tenant_id");

CREATE TABLE IF NOT EXISTS "alerts" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "channel_id" UUID,
    "channel" "AlertChannel" NOT NULL,
    "title" VARCHAR(240) NOT NULL,
    "body" TEXT NOT NULL,
    "severity" "Severity" NOT NULL,
    "delivered" BOOLEAN NOT NULL DEFAULT FALSE,
    "error_message" TEXT,
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "alerts_pkey" PRIMARY KEY ("id")
);

CREATE INDEX IF NOT EXISTS "alerts_tenant_id_created_at_idx" ON "alerts"("tenant_id", "created_at");

CREATE TABLE IF NOT EXISTS "git_webhook_endpoints" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "project_id" UUID NOT NULL,
    "provider" VARCHAR(16) NOT NULL,
    "name" VARCHAR(80) NOT NULL,
    "secret_hash" TEXT NOT NULL,
    "secret_prefix" VARCHAR(12) NOT NULL,
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "created_by" UUID,
    CONSTRAINT "git_webhook_endpoints_pkey" PRIMARY KEY ("id")
);

CREATE INDEX IF NOT EXISTS "git_webhook_endpoints_tenant_id_project_id_idx" ON "git_webhook_endpoints"("tenant_id", "project_id");

CREATE TABLE IF NOT EXISTS "on_chain_watches" (
    "id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "asset_id" UUID NOT NULL,
    "last_bytecode_hash" TEXT,
    "last_polled_at" TIMESTAMPTZ(6),
    "enabled" BOOLEAN NOT NULL DEFAULT TRUE,
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "created_by" UUID,
    CONSTRAINT "on_chain_watches_pkey" PRIMARY KEY ("id")
);

CREATE INDEX IF NOT EXISTS "on_chain_watches_tenant_id_asset_id_idx" ON "on_chain_watches"("tenant_id", "asset_id");

ALTER TABLE "workflow_runs" DROP CONSTRAINT IF EXISTS "workflow_runs_tenant_id_fkey";
ALTER TABLE "workflow_runs" ADD CONSTRAINT "workflow_runs_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "workflow_runs" DROP CONSTRAINT IF EXISTS "workflow_runs_project_id_fkey";
ALTER TABLE "workflow_runs" ADD CONSTRAINT "workflow_runs_project_id_fkey" FOREIGN KEY ("project_id") REFERENCES "projects"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "workflow_runs" DROP CONSTRAINT IF EXISTS "workflow_runs_scan_id_fkey";
ALTER TABLE "workflow_runs" ADD CONSTRAINT "workflow_runs_scan_id_fkey" FOREIGN KEY ("scan_id") REFERENCES "scans"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "audit_events" DROP CONSTRAINT IF EXISTS "audit_events_tenant_id_fkey";
ALTER TABLE "audit_events" ADD CONSTRAINT "audit_events_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "notification_channels" DROP CONSTRAINT IF EXISTS "notification_channels_tenant_id_fkey";
ALTER TABLE "notification_channels" ADD CONSTRAINT "notification_channels_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "alerts" DROP CONSTRAINT IF EXISTS "alerts_tenant_id_fkey";
ALTER TABLE "alerts" ADD CONSTRAINT "alerts_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "alerts" DROP CONSTRAINT IF EXISTS "alerts_channel_id_fkey";
ALTER TABLE "alerts" ADD CONSTRAINT "alerts_channel_id_fkey" FOREIGN KEY ("channel_id") REFERENCES "notification_channels"("id") ON DELETE SET NULL ON UPDATE CASCADE;

ALTER TABLE "git_webhook_endpoints" DROP CONSTRAINT IF EXISTS "git_webhook_endpoints_tenant_id_fkey";
ALTER TABLE "git_webhook_endpoints" ADD CONSTRAINT "git_webhook_endpoints_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "git_webhook_endpoints" DROP CONSTRAINT IF EXISTS "git_webhook_endpoints_project_id_fkey";
ALTER TABLE "git_webhook_endpoints" ADD CONSTRAINT "git_webhook_endpoints_project_id_fkey" FOREIGN KEY ("project_id") REFERENCES "projects"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "on_chain_watches" DROP CONSTRAINT IF EXISTS "on_chain_watches_tenant_id_fkey";
ALTER TABLE "on_chain_watches" ADD CONSTRAINT "on_chain_watches_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "on_chain_watches" DROP CONSTRAINT IF EXISTS "on_chain_watches_asset_id_fkey";
ALTER TABLE "on_chain_watches" ADD CONSTRAINT "on_chain_watches_asset_id_fkey" FOREIGN KEY ("asset_id") REFERENCES "assets"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

CREATE OR REPLACE FUNCTION prevent_audit_mutation() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'audit_events is append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS audit_events_no_update ON audit_events;
CREATE TRIGGER audit_events_no_update
  BEFORE UPDATE OR DELETE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION prevent_audit_mutation();

DO $$
DECLARE
  tbl TEXT;
BEGIN
  FOREACH tbl IN ARRAY ARRAY[
    'workflow_runs', 'audit_events', 'notification_channels', 'alerts',
    'git_webhook_endpoints', 'on_chain_watches'
  ]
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
