# OmniVigil architecture

OmniVigil is an ethical vulnerability intelligence platform. It reports weaknesses to the **asset owner only** and **does not generate or execute exploits**. Coverage is dual from day one: blockchain/DeFi and traditional applications (web, APIs, infrastructure).

## System context

```
┌────────────┐     HTTPS      ┌──────────────────┐     SQL      ┌────────────┐
│  Next.js   │ ─────────────► │  Control plane   │ ───────────► │ PostgreSQL │
│  web app   │                │  NestJS API      │              │    16      │
└────────────┘                └────────┬─────────┘              └────────────┘
                                       │
                          ScanRunner → runWorkflow
                          ┌────────────┼────────────┐
                          ▼            ▼            ▼
                   blockchain      traditional     reporting
                     engine          engine        (PDF/SARIF)
                          └────────────┬────────────┘
                                       ▼
                              correlation + AI agents


Findings never leave the owning tenant. There is no public disclosure workflow.

## Monorepo

| Path | Role |
|------|------|
| `apps/api` | Control plane: auth, tenancy, inventory, scans, findings |
| `apps/web` | Operator UI (dashboard, attack paths, findings, reports) |
| `packages/core` | Shared domain types, Zod schemas, RBAC, priority formula, error codes |
| `packages/blockchain-engine` | Smart-contract / DeFi engine (static, bytecode, on-chain, AI) |
| `packages/traditional-engine` | Web, API, SCA, and IaC engine |
| `packages/orchestrator` | In-process workflow: ingest, parallel engines, ops hooks |
| `packages/correlation` | Dedup, clustering, attack graphs, priority enrichment |
| `packages/ai-agents` | Engine + orchestrator refinement agents |
| `packages/reporting` | Markdown, JSON, CSV, SARIF 2.1, PDF |
| `packages/sandbox` | Allowlisted analyzer isolation (gVisor/Firecracker patterns) |
| `packages/secrets` | Vault / AWS Secrets Manager / env providers |
| `packages/platform` | Rate limit, AST/RPC cache, priority workers, SBOM |
| `packages/compliance` | SOC 2 / ISO 27001 / ASVS / MiCA mapping + evidence ZIP |
| `packages/feedback` | Finding triage loop and ML dataset skeleton |
| `infra/` | Terraform + Helm (NetworkPolicy, non-root, secret refs), local OTLP collector |

pnpm workspaces + Turborepo orchestrate TypeScript packages. See [ADR 0001](adr/0001-control-plane-language-and-monorepo.md), [ADR 0003](adr/0003-blockchain-engine-typescript.md), [ADR 0004](adr/0004-traditional-engine-typescript.md), and [ADR 0005](adr/0005-orchestrator-typescript.md).

## Control plane

The API is a 12-factor NestJS service:

- Configuration from environment variables only (`apps/api/src/config/env.ts`).
- PostgreSQL persistence via Prisma, with SQL migrations checked in.
- JWT (short-lived) and hashed API keys (`ovig_live_` prefix).
- Permission-based RBAC (`@omnivigil/core`) enforced by guards.
- Structured JSON logs (Pino). Secrets in headers are redacted.
- OpenTelemetry traces when `OTEL_EXPORTER_OTLP_ENDPOINT` is set; otherwise a no-op. Pino logs include `trace_id`/`span_id` when a span is active.
- Prometheus `/metrics` on the API (`:8080/metrics`) and worker (`:9464/metrics`): scan duration, findings by severity/engine, queue depth/latency, active workers, AI-agent tokens/latency.
- OpenAPI 3.1 at `/docs` and `/openapi.json` (self-hosted, no CDN).
- Per-tenant/user/IP token-bucket rate limits (`X-RateLimit-*`).
- Analyzer subprocesses run through `@omnivigil/sandbox` (allowlist, no secrets, optional gVisor/Firecracker).
- Secrets hydrate from Vault or AWS Secrets Manager when `*_REF` is set.

Layering: HTTP controllers → application services → Prisma. Controllers do not issue queries. Prisma types are mapped to `@omnivigil/core` models before they leave a service.

`POST /v1/scans` with `engine: "blockchain"` runs `@omnivigil/blockchain-engine` on **contract** assets. `engine: "traditional"` runs `@omnivigil/traditional-engine` on **web_app**, **api**, **repository**, and **infrastructure** assets. `engine: "orchestrated"` fans both out in parallel, then correlates, refines, builds attack graphs, and writes an owner-only report. Catalogs: [detectors-blockchain.md](detectors-blockchain.md), [detectors-traditional.md](detectors-traditional.md).

Every persisted `Finding` includes **Owner Action**, an optional **defensive** patch sketch, and

`priorityScore = round((exploitability × impactScore × assetCriticality) / 10)` (factors 1–10, result 0–100).

Reports export as Markdown, JSON, CSV, SARIF 2.1, and PDF (executive summary, technical deep-dive, prioritized remediation roadmap). The dashboard renders severity mix, React Flow attack paths, and workflow timelines.

Continuous operations: HMAC GitHub/GitLab webhooks (`POST /v1/hooks/git/:id`), read-only `eth_getCode` on-chain watches, and webhook/Slack/PagerDuty-style alerts that never include exploit evidence.

Enterprise controls: PostgreSQL RLS plus application `tenant_id` filters, append-only `audit_events` (mutation trigger), per-tenant `retentionDays` (audit is retained), OIDC/SAML 2.0 hooks, permission-based RBAC for reports, audit, webhooks, settings, and `compliance:export`. Findings map to SOC 2, ISO/IEC 27001:2022, OWASP ASVS 4.0, and MiCA. Analysts triage via Confirm / False Positive / Mitigated. Evidence packs are signed ZIPs. See [threat-model.md](threat-model.md), [deployment/kubernetes.md](deployment/kubernetes.md), and [deployment/air-gapped.md](deployment/air-gapped.md).

## Multi-tenancy

Every tenant-scoped table has `tenant_id`. Authorization uses the tenant in the authenticated principal, never a client-supplied tenant id.

Two isolation mechanisms run together:

1. **Application filter** — every query includes `tenantId` from the principal.
2. **PostgreSQL RLS** — `SET LOCAL app.current_tenant_id` inside `PrismaService.withTenant`. Policies fail closed when the setting is empty.

The local database owner bypasses RLS unless `FORCE ROW LEVEL SECURITY` is set (migration `20260917130000_force_rls`). Superusers still bypass. Production `DATABASE_URL` must use `omnivigil_app` (`NOBYPASSRLS`), not the table owner.

## Domain model

Canonical types live in `packages/core`. Persistence mirrors them:

- **Tenant**, **User** (`owner` \| `admin` \| `analyst` \| `viewer`)
- **Project**, **Asset** (discriminated: contract, web app, API, repository, infrastructure)
- **Scan**, **WorkflowRun**, **Finding**, **FindingFeedback**, **AttackPath**, **Report**, **EvidencePack**, **Remediation**, **AuditEvent**, **NotificationChannel**, **Alert**

`Finding` is the critical record: severity, confidence 0–100, CWE/SWC/OWASP, location (source or contract), structured evidence, false-positive probability, status, and `complianceMappings` (SOC 2, ISO 27001:2022, ASVS 4.0, MiCA). Evidence must not contain exploit payloads.

Soft deletes apply to tenants, users, projects, assets, reports, and remediations. Scans and findings are retained as audit records.

## Authn / authz

- `POST /v1/auth/register` (and `POST /v1/tenants`) creates a tenant and owner.
- `POST /v1/auth/login` (and `switch-tenant`) issues a JWT (`sub`, `tid`, `role`) and sets an HttpOnly `omnivigil_session` cookie (`Secure`, `SameSite=Lax`) plus a non-HttpOnly `omnivigil_csrf` cookie. Browser clients send the cookie; machine clients may send `Authorization: Bearer`. Cookie-authenticated mutating requests must send `X-Omnivigil-CSRF` matching the CSRF cookie (double-submit).
- `POST /v1/auth/oidc` exchanges a tenant-scoped ID token after structural claim checks. `POST /v1/auth/saml/acs` is the SAML ACS hook.
- API keys are HMAC-SHA256 hashed with a server-side pepper. The raw secret is returned once.
- Guards check **permissions**, not ad-hoc role names, so the matrix can evolve in one place.

## What this revision does not do

- Generate or execute exploits (including live Nuclei/ZAP attack payloads).
- Share findings outside the tenant.
- Provide a platform super-admin that lists all tenants.
