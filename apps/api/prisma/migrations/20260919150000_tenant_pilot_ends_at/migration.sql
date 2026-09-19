-- 14-day pilot marker. NULL = not a pilot (no scan/asset quota).

ALTER TABLE "tenants" ADD COLUMN "pilot_ends_at" TIMESTAMPTZ(6);
