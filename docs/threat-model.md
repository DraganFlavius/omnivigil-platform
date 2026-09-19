# OmniVigil threat model

Scope: control plane and engines. Findings stay tenant-scoped. Engines never emit or execute exploits. This is not a SOC 2 attestation.

| Threat | Control | Test id | Residual |
| --- | --- | --- | --- |
| Superuser `DATABASE_URL` bypasses RLS | Prompt 18 boot guard refuses table-owner DB in production | 1 | Operators connecting as table-owner outside boot still see all tenants |
| Cross-tenant finding list | `withTenant` + `buildFindingWhere(tenantId)` | 2 | None at application layer |
| Cross-tenant audit export | Export `where.tenantId = principal.tenantId` | 3 | Table-owner/superuser can SELECT `audit_events` |
| Cross-tenant PATCH finding | `findFirst({ id, tenantId })` → `not_found` 404, not 403 | 4 | None at application layer |
| HMAC key A + `scanId` of B | Scan lookup in the key tenant; 404/403; no persist | 5 | None if `omnivigil_app` |
| SSRF `https://127.0.0.1/` | `assertOwnerWebhookUrl` + dispatch re-check | 6 | DNS rebinding after lookup |
| SSRF `https://169.254.169.254/` metadata | HTTPS private-host block at create and dispatch | 7 | DNS rebinding after lookup |
| Hostname resolving to `10.0.0.1` | Dispatch DNS lookup rejects private A | 8 | TOCTOU between lookup and fetch |
| Tenant `rpcUrl` on watch/asset | Schema forbids `rpcUrl`; watch `.strict()` | 9 | Worker still uses control-plane RPC allowlist |
| Ingest body `tenantId=B` with key A | Tenant is the ingest key | 10 | None |
| Ingest replay within 10 minutes | In-memory Map (key+ts+body hash) → 401 | 11 | Multi-replica: each process has its own map |
| Engine child env leak | `engineChildEnv` strips DB, JWT, pepper, envelope HMAC | 12 | Child defaults to host OS user; Linux runsc optional |
| Child same OS user (Win/Darwin) | Linux: `OMNIVIGIL_SANDBOX_RUNTIME=runsc` | 12 | Residual host runtime on Windows/Darwin |

Trust boundary: Internet → NestJS RBAC → engine child (no DB/JWT) → Postgres FORCE RLS (`omnivigil_app` NOBYPASSRLS) / Vault.

Case 1 is proven only as `omnivigil_app` (`OMNIVIGIL_APP_DATABASE_URL` or `SET LOCAL ROLE`). Superuser-only reads are not a PASS.
