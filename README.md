# OmniVigil

Ethical vulnerability intelligence for **blockchain/DeFi** and **traditional applications**.

OmniVigil reports weaknesses to the **asset owner only**. It does **not** generate or execute exploits.

This repository is a multi-tenant control plane plus **blockchain** and **traditional** scanning engines, an **orchestrator / correlation** pipeline, and an owner-only **reporting** system.

## Product principles

1. **Owner-only disclosure.** Findings, attack paths, and reports never leave the tenant that owns the asset.
2. **No exploit production.** Detectors describe impact and remediation. They do not emit payloads or run them.
3. **Dual coverage.** Smart contracts and conventional apps (web, APIs, infrastructure) are first-class from day one.
4. **Enterprise tenancy.** Every persisted record that is not the tenant itself carries `tenant_id`. RBAC is permission-based (`owner`, `admin`, `analyst`, `viewer`).

## Architecture

```
apps/web (Next.js 15)  →  apps/api (NestJS)  →  PostgreSQL 16
                              ↑
                       packages/core (domain, RBAC, Zod, priority)
                       packages/orchestrator → engines + correlation + reporting
```

`packages/blockchain-engine` analyzes contract assets ([docs/detectors-blockchain.md](docs/detectors-blockchain.md)). `packages/traditional-engine` analyzes web, API, repository, and infrastructure assets ([docs/detectors-traditional.md](docs/detectors-traditional.md)). `POST /v1/scans` with `engine: "orchestrated"` runs both, then correlates and reports. See [docs/architecture.md](docs/architecture.md) and [docs/adr](docs/adr).

**Stack choices (summary):** pnpm + Turborepo; TypeScript control plane so `@omnivigil/core` is shared with the web app; Prisma migrations from commit one; Go reserved for future engines. Full rationale: [ADR 0001](docs/adr/0001-control-plane-language-and-monorepo.md).

## Repository layout

```
apps/api                 Control-plane API
apps/web                 Next.js 15 + Tailwind + shadcn-style UI
packages/core            Domain models, errors, RBAC, validation, priority
packages/blockchain-engine  Smart-contract / DeFi engine
packages/traditional-engine Web, API, SCA, and IaC engine
packages/orchestrator    Workflow, webhooks, on-chain watches, alerts, SSO hooks
packages/correlation     Dedup, clustering, attack graphs
packages/ai-agents       Heuristic refinement (legacy)
packages/ai-engine       Multi-agent LLM refinement (DLP, FP reduction, attack paths, patches)
packages/reporting       Markdown, JSON, CSV, SARIF, PDF
packages/sandbox         Analyzer isolation
packages/secrets         Vault / AWS SM
packages/platform        Rate limit, cache, workers, SBOM
packages/compliance      Framework mapping + evidence ZIP
packages/feedback        Triage loop / ML dataset
infra/                   Canonical Terraform, Helm, Kustomize, Argo CD (do not use terraform/aws or root k8s/)
docs/adr                 Architecture decision records
docs/threat-model.md     STRIDE threat model
docs/runbooks            IR, restore, secrets rotation
docs/deployment          Kubernetes and air-gapped guides
```

## Local development

Prerequisites: Node.js 20+, pnpm 9+, Docker (for PostgreSQL on host port **5433**).

```bash
cp .env.example .env
# Set OMNIVIGIL_JWT_SECRET and OMNIVIGIL_API_KEY_PEPPER to 32+ random bytes.

pnpm install
pnpm db:up
pnpm db:migrate
pnpm dev
```

- API: [http://localhost:8080](http://localhost:8080)
- OpenAPI: [http://localhost:8080/docs](http://localhost:8080/docs)
- Health: [http://localhost:8080/health](http://localhost:8080/health)
- Web: [http://localhost:3000](http://localhost:3000)

Create a tenant (also available as `POST /v1/tenants`):

```bash
curl -s http://localhost:8080/v1/auth/register \
  -H "content-type: application/json" \
  -d "{\"name\":\"Acme Security\",\"slug\":\"acme\",\"ownerName\":\"Ada\",\"ownerEmail\":\"ada@example.com\",\"ownerPassword\":\"correct-horse-battery\"}"
```

Sign in on `/login`, then open `/dashboard` (severity mix, React Flow attack paths, execution timeline), `/findings`, and `/reports`.

Optional tracing:

```bash
docker compose --profile observability up -d
# set OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318
```

## API surface (foundation)

| Method | Path | Purpose |
|--------|------|---------|
| `POST` | `/v1/auth/register` | Tenant + owner |
| `POST` | `/v1/auth/login` | JWT |
| `GET` | `/v1/auth/me` | Current principal |
| `POST` | `/v1/auth/api-keys` | Issue API key (raw secret once) |
| `CRUD` | `/v1/tenants` | Current tenant only |
| `CRUD` | `/v1/projects` | Tenant-scoped projects |
| `CRUD` | `/v1/projects/:id/assets`, `/v1/assets/:id` | Polymorphic assets |
| `POST` | `/v1/scans` | Enqueue scan (`blockchain`, `traditional`, or `orchestrated`) |
| `GET` | `/v1/scans`, `/v1/scans/:id` | Scan list / status |
| `GET` | `/v1/scans/:id/workflow` | Orchestrator stage report |
| `GET` | `/v1/findings` | Ranked by priority; includes owner action |
| `PATCH` | `/v1/findings/:id/feedback` | Confirm / false positive / mitigated |
| `POST`/`GET` | `/v1/evidence-packs` | Signed ZIP for SOC 2, ISO 27001, ASVS, MiCA |
| `GET` | `/v1/evidence-packs/:id/download` | Download evidence ZIP |
| `GET` | `/v1/dashboard` | Severity, priority buckets, attack paths, timeline |
| `GET` | `/v1/attack-paths` | Directed narratives (descriptive only) |
| `POST`/`GET` | `/v1/reports` | Compile / list Markdown, JSON, CSV, SARIF, PDF |
| `GET` | `/v1/reports/:id/download` | Native-format download |
| `GET` | `/v1/audit` | Append-only audit log |
| `POST` | `/v1/webhooks/git`, `/v1/hooks/git/:id` | Git push/PR triggers (HMAC) |
| `POST` | `/v1/notification-channels` | Webhook / Slack / PagerDuty-style alerts |
| `POST` | `/v1/on-chain-watches` | Read-only `eth_getCode` watches |
| `PATCH` | `/v1/tenants/:id/settings` | Retention + OIDC/SAML hooks |
| `GET` | `/v1/auth/oidc/start` | OIDC authorization-code + PKCE (404 if issuer unset) |
| `GET` | `/v1/auth/oidc/callback` | OIDC callback; existing user only (JIT off) |
| `POST` | `/v1/auth/oidc` | Tenant-scoped OIDC ID token exchange (legacy hook) |
| `POST`/`GET`/`DELETE` | `/v1/ingest-keys` | Tenant HMAC ingest keys (owner\|admin; secret once) |
| `POST` | `/v1/ingest/findings` | External engine HMAC ingest (findings only) |

Authenticate with `Authorization: Bearer <jwt>` or `X-API-Key: ovig_live_…`.

## Testing

```bash
pnpm test
pnpm typecheck
pnpm run generate-sbom
pnpm dogfood
pnpm self-scan
pnpm e2e
```

Domain rules live in `@omnivigil/core`. The API unit-tests password hashing, environment validation, and tenant-scoped finding filters (no database required). `pnpm dogfood` runs both engines against this repository (owner-only, no exploit generation).

## Security notes

- No secrets in source. See `.env.example`. Prefer Vault/AWS SM refs in production.
- API keys are stored as HMAC-SHA256 with a pepper. Passwords use `scrypt`.
- Logs redact `Authorization` and `X-API-Key`.
- Cross-tenant access is treated as `not_found` or `tenant_mismatch`, never as a listing of other tenants.
- Analyzers run in `@omnivigil/sandbox`. Supply-chain: `pnpm run generate-sbom` (CycloneDX 1.6 + SPDX 2.3).
- CI (GitHub Actions and GitLab) typechecks, tests, generates SBOMs, and dogfoods the engines.
