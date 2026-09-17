CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Schema truth: memberships, finding identity, contract uniqueness, API key scopes, scan leases.

CREATE TYPE "FindingEngine" AS ENUM ('blockchain', 'traditional', 'ai', 'correlation');
CREATE TYPE "ScanProfile" AS ENUM ('quick', 'standard', 'deep');

CREATE TABLE "tenant_memberships" (
    "id" UUID NOT NULL,
    "user_id" UUID NOT NULL,
    "tenant_id" UUID NOT NULL,
    "role" "UserRole" NOT NULL,
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "tenant_memberships_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "tenant_memberships_user_id_tenant_id_key" ON "tenant_memberships"("user_id", "tenant_id");
CREATE INDEX "tenant_memberships_tenant_id_idx" ON "tenant_memberships"("tenant_id");

ALTER TABLE "tenant_memberships" ADD CONSTRAINT "tenant_memberships_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "tenant_memberships" ADD CONSTRAINT "tenant_memberships_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

INSERT INTO "tenant_memberships" ("id", "user_id", "tenant_id", "role", "created_at")
SELECT gen_random_uuid(), "id", "tenant_id", "role", "created_at" FROM "users";

DROP INDEX IF EXISTS "users_email_live_key";
CREATE UNIQUE INDEX IF NOT EXISTS "users_email_key" ON "users"("email");

ALTER TABLE "api_keys" ADD COLUMN IF NOT EXISTS "scopes" TEXT[] NOT NULL DEFAULT ARRAY['scan:create','scan:read','finding:read']::TEXT[];

ALTER TABLE "assets" ADD COLUMN IF NOT EXISTS "chain_id" INTEGER;
ALTER TABLE "assets" ADD COLUMN IF NOT EXISTS "address" VARCHAR(128);

UPDATE "assets"
SET
  "chain_id" = NULLIF(config->>'chainId', '')::INTEGER,
  "address" = NULLIF(lower(config->>'address'), '')
WHERE "type" = 'contract';

CREATE UNIQUE INDEX IF NOT EXISTS "assets_tenant_chain_address_live_key"
  ON "assets"("tenant_id", "chain_id", "address")
  WHERE "type" = 'contract' AND "deleted_at" IS NULL AND "chain_id" IS NOT NULL AND "address" IS NOT NULL;

ALTER TABLE "scans" ADD COLUMN IF NOT EXISTS "profile" "ScanProfile" NOT NULL DEFAULT 'standard';
ALTER TABLE "scans" ADD COLUMN IF NOT EXISTS "progress" INTEGER NOT NULL DEFAULT 0;
ALTER TABLE "scans" ADD COLUMN IF NOT EXISTS "heartbeat_at" TIMESTAMPTZ(6);
ALTER TABLE "scans" ADD COLUMN IF NOT EXISTS "error_code" VARCHAR(64);
ALTER TABLE "scans" ADD COLUMN IF NOT EXISTS "lease_owner" VARCHAR(160);
ALTER TABLE "scans" ADD COLUMN IF NOT EXISTS "lease_until" TIMESTAMPTZ(6);
ALTER TABLE "scans" ADD COLUMN IF NOT EXISTS "attempts" INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS "scans_status_lease_until_idx" ON "scans"("status", "lease_until");

ALTER TABLE "findings" ADD COLUMN IF NOT EXISTS "engine" "FindingEngine" NOT NULL DEFAULT 'blockchain';
ALTER TABLE "findings" ADD COLUMN IF NOT EXISTS "detector_id" VARCHAR(120) NOT NULL DEFAULT 'unknown';
ALTER TABLE "findings" ADD COLUMN IF NOT EXISTS "detector_version" VARCHAR(32) NOT NULL DEFAULT '1';
ALTER TABLE "findings" ADD COLUMN IF NOT EXISTS "fingerprint" VARCHAR(64);
ALTER TABLE "findings" ADD COLUMN IF NOT EXISTS "chain_id" INTEGER;
ALTER TABLE "findings" ADD COLUMN IF NOT EXISTS "selector" VARCHAR(16);
ALTER TABLE "findings" ADD COLUMN IF NOT EXISTS "function_name" VARCHAR(120);
ALTER TABLE "findings" ADD COLUMN IF NOT EXISTS "first_seen_scan_id" UUID;
ALTER TABLE "findings" ADD COLUMN IF NOT EXISTS "last_seen_scan_id" UUID;
ALTER TABLE "findings" ADD COLUMN IF NOT EXISTS "consensus_count" INTEGER NOT NULL DEFAULT 1;
ALTER TABLE "findings" ADD COLUMN IF NOT EXISTS "engines_agreeing" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];

UPDATE "findings" SET
  "detector_id" = COALESCE(NULLIF(evidence->>'detectorId', ''), 'unknown'),
  "function_name" = NULLIF(evidence->>'functionName', ''),
  "chain_id" = NULLIF(location->>'chainId', '')::INTEGER,
  "selector" = NULLIF(location->>'functionSelector', ''),
  "first_seen_scan_id" = "scan_id",
  "last_seen_scan_id" = "scan_id",
  "fingerprint" = encode(
    digest(
      COALESCE(NULLIF(evidence->>'detectorId', ''), 'unknown')
      || '|'
      || COALESCE(location->>'chainId', '-')
      || '|'
      || "asset_id"::text
      || '|'
      || CASE
           WHEN location->>'kind' = 'source' THEN
             lower(replace(COALESCE(location->>'filePath', ''), '\', '/'))
             || ':'
             || COALESCE(location->>'startLine', '0')
             || '-'
             || COALESCE(location->>'endLine', '0')
           ELSE
             'selector:' || COALESCE(location->>'functionSelector', '')
         END,
      'sha256'
    ),
    'hex'
  );

UPDATE "findings" AS f
SET "engine" = CASE
  WHEN s.engine = 'traditional' THEN 'traditional'::"FindingEngine"
  ELSE 'blockchain'::"FindingEngine"
END
FROM "scans" AS s
WHERE s.id = f.scan_id;

WITH dups AS (
  SELECT id, row_number() OVER (PARTITION BY tenant_id, fingerprint) AS rn
  FROM findings
  WHERE status <> 'false_positive'
)
UPDATE findings f
SET fingerprint = encode(digest(f.fingerprint || f.id::text, 'sha256'), 'hex')
FROM dups
WHERE dups.id = f.id AND dups.rn > 1;

ALTER TABLE "findings" ALTER COLUMN "fingerprint" SET NOT NULL;
ALTER TABLE "findings" ALTER COLUMN "first_seen_scan_id" SET NOT NULL;
ALTER TABLE "findings" ALTER COLUMN "last_seen_scan_id" SET NOT NULL;

ALTER TABLE "findings" ADD CONSTRAINT "findings_first_seen_scan_id_fkey" FOREIGN KEY ("first_seen_scan_id") REFERENCES "scans"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "findings" ADD CONSTRAINT "findings_last_seen_scan_id_fkey" FOREIGN KEY ("last_seen_scan_id") REFERENCES "scans"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

CREATE INDEX IF NOT EXISTS "findings_tenant_id_fingerprint_idx" ON "findings"("tenant_id", "fingerprint");
CREATE UNIQUE INDEX IF NOT EXISTS "findings_tenant_fingerprint_active_key"
  ON "findings"("tenant_id", "fingerprint")
  WHERE "status" <> 'false_positive';

CREATE INDEX IF NOT EXISTS "assets_tenant_id_chain_id_address_idx" ON "assets"("tenant_id", "chain_id", "address");

ALTER TABLE "tenant_memberships" ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON "tenant_memberships";
CREATE POLICY tenant_isolation ON "tenant_memberships" USING (
  tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
);
