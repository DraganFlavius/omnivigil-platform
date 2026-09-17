# Evidence pack

This pack identifies findings. It is not a pentest letter.
Corpus recall is defined in docs/corpus-gate.md. No comparison to Slither.

`POST /v1/reports` with `format` `sarif`, `json`, or `evidence_json`. Download: `GET /v1/reports/:id/download`.

SARIF 2.1 results cite `ruleId` = detectorId, `fingerprints.omnivigil` = finding fingerprint, and `properties.detectorVersion`, `parser`, `engine`, `confidence`. Locations use `physicalLocation` (file + startLine/endLine for source).

JSON / evidence_json body: `{ tenantId, projectId, scanId, generatedAt, findings, sha256 }`. Findings list fingerprint, detectorId, detectorVersion, parser, severity, confidence, status, location, firstSeenScanId, lastSeenScanId, consensusCount. `sha256` is hex SHA-256 of canonical JSON of that findings array. `secrets-hardcoded` rows omit snippets. `evidence_json` is stored as `json`.

Analyst and viewer may download if they already have `report:read` (same as `finding:read` for those roles). Roles are not widened.
