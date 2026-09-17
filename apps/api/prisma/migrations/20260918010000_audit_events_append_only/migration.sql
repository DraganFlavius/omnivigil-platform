-- Append-only audit_events: omnivigil_app may SELECT and INSERT, never UPDATE or DELETE.

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'omnivigil_app') THEN
    REVOKE UPDATE, DELETE ON TABLE "audit_events" FROM omnivigil_app;
  END IF;
END $$;

COMMENT ON TABLE "audit_events" IS 'Append-only. omnivigil_app: SELECT, INSERT. UPDATE/DELETE revoked.';
