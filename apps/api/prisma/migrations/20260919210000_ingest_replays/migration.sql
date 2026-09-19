-- HMAC ingest replay window (10 minutes, same as Prompt 20).
-- Shared across API replicas via unique (key_id, ts, body_hash).
-- Later job: DELETE FROM ingest_replays WHERE created_at < now() - interval '10 minutes';
-- Claim path also runs that DELETE cheaply before INSERT.

CREATE TABLE "ingest_replays" (
    "key_id" UUID NOT NULL,
    "ts" BIGINT NOT NULL,
    "body_hash" VARCHAR(64) NOT NULL,
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ingest_replays_pkey" PRIMARY KEY ("key_id", "ts", "body_hash")
);

CREATE INDEX "ingest_replays_created_at_idx" ON "ingest_replays"("created_at");

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'omnivigil_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON "ingest_replays" TO omnivigil_app;
  END IF;
END $$;
