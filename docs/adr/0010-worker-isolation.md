# 0010 — Isolate analysis engines from the HTTP control plane

Date: 2026-09-17

## Status

Accepted

## Context

`ScanRunnerService` previously lived in the same Nest `AppModule` as JWT issuance. A request server could therefore load `@omnivigil/blockchain-engine` and `@omnivigil/traditional-engine` — regex/IR-lite Solidity walks and traditional SAST — in the same process that holds `OMNIVIGIL_JWT_SECRET` and tenant credentials.

A later split moved engines into `WorkerModule`, but they still shared a process with the worker Prisma client.

## Decision

- `AppModule` is HTTP-only. It must not import the blockchain or traditional engines, it must not import `engine-child.ts`, and it must not provide `ScanRunnerService`.
- `WorkerModule` is the worker process entry (`apps/api/src/worker.ts`). It loads Prisma, destinations, and watches. It does **not** import the analysis engines.
- For each asset, the worker writes a job JSON into a `mkdtemp` directory (mode 0700), spawns `process.execPath dist/engine-child.js <job>`, and reads findings from the output **file**. Stderr is capped and never parsed as findings or as code.
- `engine-child.js` may import the engines. It must not import Prisma, Nest `AppModule`, JWT secrets, or destination HMAC keys. The child env is an allowlist with `DATABASE_URL`, JWT, pepper, evidence HMAC, and destination envelope keys stripped.
- Finding persistence stays in the worker, tenant-scoped via Prisma `withTenant`. Fingerprint upsert rules (Prompt 6.1) are unchanged. There is no in-process engine fallback.

## Residual risk

The engine child is still the same OS user as the worker; gVisor (or a user namespace) remains the next isolation layer and is not implemented in this pass.

## Consequences

HTTP `POST /v1/scans` only enqueues a Scan row (`status=queued`). A worker process must be running to lease scans and spawn `engine-child`. `OMNIVIGIL_SCAN_SYNC` is unused leftover; it does not run engines inside the API process and does not block the HTTP response.
