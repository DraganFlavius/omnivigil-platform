# Owner-only finding delivery

Findings leave a tenant only toward destinations the owner configured (`POST /v1/destinations`). The worker signs `scan.completed` and `finding.regressed` with HMAC-SHA256. Webhook bodies contain fingerprint, detectorId, severity, confidence, and location — never exploit text, never `evidence.snippet`. `secrets-hardcoded` is fingerprint + detectorId only.

`email_disabled until Prompt 15+` (no SMTP this prompt). HTTPS only; private, loopback, link-local, and metadata hosts are rejected.

`scan.completed` lists fingerprints first seen on that scan. `finding.regressed` fires only when a `false_positive` or `remediated` finding matches again. Open fingerprints are not re-notified. SARIF is created if missing; download via `/v1/reports/:id/download`.
