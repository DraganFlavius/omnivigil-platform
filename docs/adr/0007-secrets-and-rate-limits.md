# ADR 0007: Secrets manager interfaces and rate limiting

- Status: Accepted
- Date: 2026-09-16

## Context

JWT signing material and the API-key pepper must not live in ConfigMaps or container images. The control plane must also enforce per-tenant and per-user throttles at the API edge.

## Decision

1. `@omnivigil/secrets` defines `SecretProvider` with three implementations: environment (dev), HashiCorp Vault KV v2, and AWS Secrets Manager (SigV4 `GetSecretValue`).
2. Production sets `OMNIVIGIL_JWT_SECRET_REF` / `OMNIVIGIL_API_KEY_PEPPER_REF` (`vault:…` or `aws:…`). `hydrateSecretsFromManager()` runs before NestJS config validation.
3. Secret values are never logged; paths are redacted.
4. `@omnivigil/platform` `RateLimiter` is a token bucket keyed by IP, tenant, user, and route class (`auth`, `scan-create`, `default`). Multi-replica deployments should replace the in-memory map with Redis using the same key scheme.

## Consequences

- Helm injects only secret *references* via CSI / External Secrets. Live values stay in Vault or AWS SM.
- Evidence-pack HMAC keys use `OMNIVIGIL_EVIDENCE_HMAC_KEY` or fall back to the JWT secret inside the tenant boundary.
