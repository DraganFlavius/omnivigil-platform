-- Prompt 34: track when a tenant was suspended for the 7-day owner export grace.
ALTER TABLE "tenants" ADD COLUMN IF NOT EXISTS "suspended_at" TIMESTAMPTZ;
UPDATE "tenants"
SET "suspended_at" = COALESCE("suspended_at", "updated_at")
WHERE "status" = 'suspended' AND "suspended_at" IS NULL;
