# ADR 0008: Compliance mapping and signed evidence packs

- Status: Accepted
- Date: 2026-09-16

## Context

Enterprise customers require auditor-ready mapping of every Finding to SOC 2 Type II Trust Services Criteria, ISO/IEC 27001:2022 Annex A, OWASP ASVS 4.0, and (for Web3 assets) MiCA (Regulation (EU) 2023/1114).

## Decision

1. `@omnivigil/compliance` maps detector id, CWE, and asset type onto control IDs. Mapping is **additive** — it does not create a new scanner.
2. The orchestrator `compliance` workflow stage attaches `complianceMappings` to every actionable finding before persistence.
3. `POST /v1/evidence-packs` builds a ZIP: `manifest.json`, sanitized `findings.json` (no exploit evidence), `mapping-matrix.csv`, JSON + PDF reports, `audit-log.json`, and `SIGNATURE.json` (SHA-256 + HMAC-SHA256).
4. Packs are tenant-scoped, RLS-protected, and require `compliance:export`.

MiCA mappings apply to contract assets and to traditional assets that bridge to contracts (web3 frontends). They address Art. 66/67/70/76/92 and Title III disclosure — not legal advice.

## Consequences

- Analysts can triage findings (`PATCH /v1/findings/:id/feedback`) without changing the mapping catalog.
- External auditors receive a signed ZIP; they never receive exploit payloads.
