# Production readiness

Operator scorecard. Status is `PASS`, `FAIL`, or `RESIDUAL`. Evidence is a repo pointer only — not marketing.

| Control | Status | Evidence |
|---------|--------|----------|
| HTTP AppModule has zero engine imports | PASS | `apps/api/src/app.module.ts` |
| Production boot rejects DB owner + toy secrets | PASS | `apps/api/src/config/production-guard.ts` |
| Production rejects ALLOW_UNVERIFIED_ASSETS | PASS | `apps/api/src/config/production-guard.ts` |
| Findings unique (tenantId, fingerprint) | PASS | `apps/api/prisma/schema.prisma` |
| SECURITY DEFINER functions set search_path | PASS | `apps/api/prisma/migrations/20260917150000_strict_finding_unique_definer/migration.sql` |
| Session jti revoked on logout | PASS | `apps/api/src/modules/auth/auth.service.ts` |
| Ownership required before scan (flag off) | PASS | `apps/api/src/modules/scans/scan-ownership.ts` |
| Corpus gate file exists and lists ≥26 positives | PASS | `packages/blockchain-engine/src/corpus-gate.test.ts` |
| Compose prod-sim splits migrate owner vs api app-role | PASS | `docker-compose.prod-sim.yml` |
| Backup script refuses omnivigil_app | PASS | `scripts/backup.mjs` |
| self-scan script exists | PASS | `scripts/security-self-scan.mjs` |
| Ingest replay store is Postgres | PASS | `apps/api/prisma/migrations/20260919210000_ingest_replays/migration.sql` |
| api/worker containers non-root | PASS | `docker-compose.prod-sim.yml` |
| Engine child runsc path exists + CI linux test | PASS | `scripts/runsc-engine-child.sh` |
| Windows/Darwin host runtime; no user namespace on those OS | RESIDUAL | `docs/adr/0010-worker-isolation.md` |
| Email sink is log unless SMTP/WEBHOOK set | RESIDUAL | `apps/api/src/modules/destinations/mailer.ts` |
| OIDC JIT off (no SCIM) | RESIDUAL | `apps/api/src/modules/auth/auth.service.ts` |
| No customer-managed KMS | RESIDUAL | `infra/terraform/modules/kms/` |
| No pentest report in repo | RESIDUAL | `docs/evidence-pack.md` |
| Solidity/TS AST is not Slither/Semgrep | RESIDUAL | `docs/corpus-gate.md` |
| Hard-delete of tenant data not implemented | RESIDUAL | `docs/runbooks/pilot-14d.md` |

CI: `node scripts/prod-scorecard.mjs` exits 1 if any PASS evidence is missing or broken. RESIDUAL rows stay residual until the control changes.
