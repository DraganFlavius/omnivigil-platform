# ADR 0009: Priority queues, analysis caches, SBOM, and feedback/ML skeleton

- Status: Accepted
- Date: 2026-09-16

## Context

Orchestrated scans fan out many engine jobs. Re-parsing identical ASTs and repeating `eth_getCode` wastes CPU. High-criticality contracts must not wait behind routine repository scans. Supply-chain attestation and false-positive calibration are required for Fortune 500 onboarding.

## Decision

1. `@omnivigil/platform` provides a content-addressed TTL cache (`ast`, `deps`, `rpc`) and a binary-heap priority queue. The worker pool always dequeues the highest `scanPriority(criticality, weight)`. In-flight jobs are not cancelled (pre-emption at schedule time).
2. Engines consult the cache for Solidity/TS AST work, SCA manifests, and JSON-RPC reads.
3. SBOM generation emits CycloneDX 1.6 and SPDX 2.3 from `pnpm-lock.yaml` via `pnpm run generate-sbom` (not the pnpm 11 builtin `pnpm sbom`). CI uses `--frozen-lockfile`; `.npmrc` sets `save-exact=true`.
4. `@omnivigil/feedback` records Confirm / False Positive / Mitigated, adjusts confidence, and writes versioned JSONL training examples (no source that could reconstruct an exploit). Detector priors feed `refineFinding` on subsequent scans.

## Consequences

- Redis is the production cache/rate-limit backing store (same key scheme); in-process maps are the single-node default.
- Dogfood CI runs OmniVigil engines against this repository with `OMNIVIGIL_SKIP_EXTERNAL_TOOLS=true`.
