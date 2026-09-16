# ADR 0003: Blockchain engine language (TypeScript v1)

- Status: Accepted
- Date: 2026-09-16

## Context

ADR 0001 reserved Go for scanning engines. The control plane and `@omnivigil/core` (Finding schema, RBAC, Zod) are TypeScript. The orchestrator must persist engine output as first-class `Finding` / `AttackPath` rows in the NestJS API.

## Decision

Implement `@omnivigil/blockchain-engine` **v1 in TypeScript**, sharing `@omnivigil/core` types and integrating directly into `ScansService`.

CPU-heavy symbolic execution remains **optional subprocesses** (Mythril, Halmos, Slither, Aderyn, Heimdall). A later revision may move those workers to Go without changing the Finding contract.

## Rationale

- One Finding schema: no protobuf/OpenAPI duplication between engine and API.
- Custom detectors, call graphs, on-chain probes, and AI refinement are I/O- and IR-bound, not inner-loop SAT.
- Tests and CI run on the same Node toolchain as the rest of the monorepo.

## Consequences

- Engine package builds with tsup (ESM + CJS) so Nest (CommonJS) can `require` it.
- Go remains valid for a future `packages/blockchain-engine-native` worker if symbolic search needs it.
