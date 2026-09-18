-- Process-global worker liveness. One row (id=default). Not tenant-scoped.

CREATE TABLE "worker_heartbeats" (
    "id" VARCHAR(64) NOT NULL,
    "heartbeat_at" TIMESTAMPTZ(6) NOT NULL,
    "updated_at" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "worker_heartbeats_pkey" PRIMARY KEY ("id")
);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'omnivigil_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON "worker_heartbeats" TO omnivigil_app;
  END IF;
END $$;
