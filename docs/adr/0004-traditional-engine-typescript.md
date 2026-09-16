# ADR 0004: Traditional engine language (TypeScript v1)

- Status: Accepted
- Date: 2026-09-16

## Context

ADR 0001 reserved Go for scanning engines. `@omnivigil/core` Finding/AttackPath types and the NestJS orchestrator are TypeScript. The blockchain engine (ADR 0003) already ships as a TypeScript package with optional CLI workers.

## Decision

Implement `@omnivigil/traditional-engine` **v1 in TypeScript**, using the TypeScript compiler API for JS/TS AST walks and optional Semgrep/CodeQL/Trivy/Checkov/Nuclei/ZAP subprocesses.

## Rationale

- Same Finding contract as the blockchain engine; the scan runner persists both.
- TypeScript AST is the highest-fidelity walker available in this monorepo without native add-ons.
- Live DAST that fires payloads is an ethical non-goal; adapters stay passive.

## Consequences

- Package builds with tsup (ESM + CJS) for Nest CommonJS.
- A later Go worker can host CPU-heavy CodeQL DBs without changing Finding JSON.
