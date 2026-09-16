# OmniVigil platform threat model (STRIDE)

Scope: the OmniVigil **control plane and engines themselves**, not customer applications. Findings remain tenant-scoped. Engines never generate or execute exploits.

| Asset | Example |
| --- | --- |
| Tenant data | Findings, attack paths, reports, evidence packs, audit events |
| Secrets | JWT signing key, API-key pepper, Vault token, webhook HMAC, evidence HMAC |
| Analyzers | Slither, Semgrep, Heimdall running on tenant source |
| Identity | Local JWT, API keys, OIDC/SAML hooks |
| Supply chain | pnpm lockfile, container images, Helm chart |

## STRIDE

### Spoofing

- Stolen JWT / API key impersonates an analyst. **Mitigation:** short TTL (900s), HMAC-hashed API keys, SSO claim checks, tenant id taken only from the principal.
- Forged git webhook. **Mitigation:** HMAC-SHA256 over the raw body; constant-time compare.

### Tampering

- Analyzer process writes outside the scan directory or patches `node_modules`. **Mitigation:** allowlisted binaries, read-only gVisor/Firecracker root, cwd jail, no shell.
- Audit log mutation. **Mitigation:** PostgreSQL trigger `prevent_audit_mutation`; append-only.
- Evidence pack alteration after export. **Mitigation:** SHA-256 + HMAC-SHA256 in `SIGNATURE.json`.

### Repudiation

- Analyst denies a false-positive mark. **Mitigation:** `finding.feedback` audit events plus `finding_feedback` rows with actor id and prior scores.

### Information disclosure

- SSRF via `baseUrl` / `rpcUrl` / repository URL hitting metadata services. **Mitigation:** public-HTTPS URL schema, private-host block, git host allowlist.
- Secrets in logs. **Mitigation:** Pino redaction, isolated analyzer env, Vault/AWS SM refs.
- Cross-tenant read. **Mitigation:** application `tenantId` filter + PostgreSQL RLS fail-closed.
- Evidence JSON leaking exploit payloads. **Mitigation:** sanitizer drops raw `evidence` except detector id / engines / ethical flags.

### Denial of service

- Scan flood. **Mitigation:** per-tenant/user/IP token buckets; stricter `scan-create` class; worker pool concurrency cap; analyzer timeouts and stdout caps.
- Zip bomb / huge upload. **Mitigation:** 2 MB JSON body limit, source file count/size caps, NUL-byte rejection.

### Elevation of privilege

- Viewer exports evidence or triages findings. **Mitigation:** permission `compliance:export` and `finding:update`; viewers have neither.
- Sandbox escape via un-allowlisted helper. **Mitigation:** basename allowlist; production forbids process fallback.

## Trust boundaries

```
Internet → API gateway (TLS, rate limit, schema) → NestJS (RBAC, RLS)
                ↓
        Sandbox (no net, no secrets) ← tenant source
                ↓
        PostgreSQL (RLS)     Vault / AWS SM
```

Residual risk: in-process `process` sandbox on Windows developer workstations; document that production uses gVisor or Firecracker.
