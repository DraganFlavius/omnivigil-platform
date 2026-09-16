# ADR 0005: Orchestrator, correlation, and reporting in TypeScript

- Status: Accepted
- Date: 2026-09-16

## Context

The product brief allows Temporal or a custom workflow engine in Go or Python. ADR 0001 already selected TypeScript for the control plane so `@omnivigil/core` is shared with NestJS and Next.js. A Go Temporal worker would duplicate Finding, RBAC, and report contracts.

## Decision

1. Implement `@omnivigil/orchestrator` as an **in-process, Temporal-shaped workflow** in TypeScript (stages with duration and status), invoked by `ScanRunnerService`.
2. Put cross-engine **deduplication, clustering, and attack-graph construction** in `@omnivigil/correlation`.
3. Put owner-facing **Markdown / JSON / CSV / SARIF / PDF** compilation in `@omnivigil/reporting`.
4. Put post-correlation **multi-agent refinement** (confidence, false-positive filter, remediation drafting, business impact) in `@omnivigil/ai-agents`.
5. Keep Git webhooks, read-only on-chain watches (`eth_getCode` only), alerting, SSO claim checks, and retention policy enforcement on the NestJS control plane.

Do not introduce a Go or Temporal cluster in this revision.

## Rationale

- Every scan, including single-engine jobs, must emit `ownerAction`, a defensive `patchSnippet`, and `priorityScore = round((E × I × C) / 10)`.
- Correlation needs both engine outputs in one process; `Promise.allSettled` is the parallel fan-out.
- PDF generation is a text PDF 1.4 writer (Helvetica) so the API does not launch a browser.
- SSO is hook-first: OIDC claim checks now, JWKS verification and SAML ACS consumption later.

## Consequences

- `POST /v1/scans` with `engine: "orchestrated"` runs blockchain and traditional jobs together.
- Audit events are append-only (PostgreSQL trigger). Retention never deletes `audit_events`.
- A later Temporal/Go worker can implement the same stage names without changing the Finding contract.
