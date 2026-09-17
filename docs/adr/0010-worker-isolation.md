# 0010 — Isolate analysis engines from the HTTP control plane

Date: 2026-09-17

## Status

Accepted

## Context

`ScanRunnerService` previously lived in the same Nest `AppModule` as JWT issuance. A request server could therefore load `@omnivigil/blockchain-engine` and `@omnivigil/traditional-engine` — regex/IR-lite Solidity walks and traditional SAST — in the same process that holds `OMNIVIGIL_JWT_SECRET` and tenant credentials.

## Decision

- `AppModule` is HTTP-only. It must not import the blockchain or traditional engines, and it must not provide `ScanRunnerService`.
- `WorkerModule` is the worker process entry (`apps/api/src/worker.ts`). It may import the engines and run `drainOnce()`.
- Finding persistence stays in the worker, tenant-scoped via Prisma `withTenant`. `persistWorkflowOutput()` is extracted so HMAC ingest can replace the in-process writer later without rewriting the upsert rules.

## Residual risk

Engines still run in-process with the worker's Prisma client and database credentials. A compromised detector therefore still has the worker's data-plane identity.

The next isolation step is a gVisor (or equivalent) child for analyzer execution. That is **not** implemented in this pass.

## Consequences

HTTP `POST /v1/scans` only enqueues a Scan row (`status=queued`). A worker process must be running to lease and execute scans. `OMNIVIGIL_SCAN_SYNC` is unused leftover; it does not run engines inside the API process and does not block the HTTP response.
