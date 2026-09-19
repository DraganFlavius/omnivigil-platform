-- Password login + invite accept throttles (15-minute rolling windows).
-- Not tenant-scoped: checked before auth. Unique key = bucket identity.

CREATE TABLE "auth_throttles" (
    "key" VARCHAR(191) NOT NULL,
    "window_start" TIMESTAMPTZ(6) NOT NULL,
    "count" INTEGER NOT NULL DEFAULT 0,
    "updated_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "auth_throttles_pkey" PRIMARY KEY ("key")
);

CREATE INDEX "auth_throttles_window_start_idx" ON "auth_throttles"("window_start");

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'omnivigil_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON "auth_throttles" TO omnivigil_app;
  END IF;
END $$;
