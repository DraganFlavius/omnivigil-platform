# ADR 0001: Control-plane language and monorepo tool

- Status: Accepted
- Date: 2026-09-15

## Context

OmniVigil needs an enterprise control plane (tenancy, RBAC, inventory, findings) and, later, CPU-heavy scanning engines. The repository must be a monorepo. The product brief prefers Go for the API, and allows TypeScript/NestJS with justification. The host used for this foundation does not have a Go toolchain installed, and installing one system-wide was out of scope for the application bootstrap.

## Decision

1. **Monorepo tool: pnpm workspaces + Turborepo** (not Nx).
2. **Control-plane API: TypeScript + NestJS + Prisma.**
3. **Scanning engines remain language-open**, with Go the intended implementation language when those packages are filled in.

## Rationale

### Turborepo over Nx

- The brief asked for pnpm + Turborepo unless Nx was strongly preferred.
- The foundation is a small number of apps and libraries. Nx's graph, generators, and inference add operational weight without a matching need.
- Turborepo's task pipeline (`build` / `test` / `lint` / `dev`) maps cleanly onto mixed placeholder and real packages.
- Go packages, when added, can be invoked from `turbo.json` via `go test` / `go build` scripts without adopting Nx's Go plugin.

### NestJS for the control plane

The control plane is an I/O-bound multi-tenant HTTP service, not a scanner:

- `packages/core` is the source of truth for domain types, Zod schemas, RBAC, and error codes. NestJS and Next.js both import it. A Go API would duplicate that contract or require a generation step we do not have yet.
- Prisma gives type-safe PostgreSQL access and checked-in migrations from the first commit, matching the persistence requirement.
- NestJS modules, guards, OpenAPI (`/docs`), and dependency injection are the standard shape of a Fortune-500-style control plane in TypeScript.
- Password hashing uses `scrypt` from the Node standard library so the API has no native crypto add-on.

Go remains the better default for **engines** (concurrency, single static binary, existing smart-contract tooling). Those packages are placeholders in this revision and should be implemented in Go unless a later ADR says otherwise.

If a Go API is required later, keep NestJS as the BFF or migrate behind the existing OpenAPI document. Do not split domain types ad hoc.

## Consequences

- Engineers working on tenancy, RBAC, and CRUD stay in TypeScript.
- Engine teams can introduce Go modules under `packages/blockchain-engine` and `packages/traditional-engine` without rewriting the control plane.
- Shared types must stay in `@omnivigil/core`. Prisma models map to those types; they are not the public API.
