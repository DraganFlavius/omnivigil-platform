# @omnivigil/orchestrator

Custom workflow engine (Temporal-compatible stage model, in-process TypeScript).

Stages: ingest → parallel engines → deduplicate/cluster → AI refine → attack graph → report.

Also: Git webhook verification, read-only on-chain watches, alerting, SSO claim checks, retention planning.

See [ADR 0005](../../docs/adr/0005-orchestrator-typescript.md).
