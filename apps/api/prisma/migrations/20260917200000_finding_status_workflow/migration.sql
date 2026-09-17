-- Analyst dispose + owner ack. Do not touch RLS or (tenant_id, fingerprint).

ALTER TYPE "FindingStatus" ADD VALUE 'suppressed';

ALTER TABLE "findings"
  ADD COLUMN "acked_at" TIMESTAMPTZ(6),
  ADD COLUMN "acked_by" UUID,
  ADD COLUMN "status_reason" VARCHAR(500),
  ADD COLUMN "status_changed_at" TIMESTAMPTZ(6),
  ADD COLUMN "status_changed_by" UUID;
