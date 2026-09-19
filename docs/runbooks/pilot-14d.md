# 14-day pilot onboarding

Pilot = `tenants.pilot_ends_at` set (Prisma `pilotEndsAt`). Null = not a pilot; no scan/asset quota. There is no `plan` or `metadata.pilot` column.

## What they get

- 1 tenant, 3 projects (operational cap; not API-enforced), 10 assets, 20 scans / rolling 24h
- `GET /v1/meta/quota` (`scan:read`) → `{ scans: { used, max, window: "24h" }, assets: { used, max } }` (`max` null = unlimited)

## What they do not get

- Unverified assets (`OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS` stays false in prod)
- Email digests (`type=email`; log sink unless `OMNIVIGIL_SMTP_URL` / `OMNIVIGIL_MAIL_WEBHOOK`)
- Slither comparison (not a product surface)

## Provision

1. `POST /v1/auth/register` (or `POST /v1/tenants`) — one tenant + owner.
2. Table-owner SQL: `UPDATE tenants SET pilot_ends_at = now() + interval '14 days' WHERE slug = '<slug>';`
3. `POST /v1/projects` — stay at 3. `POST /v1/projects/:projectId/assets` — 11th asset is `409` `asset_quota`.

## Ownership (required before scan)

Unverified assets cannot be scanned. Methods (Prompt 27):

- `github_admin`: `POST /v1/projects/:projectId/assets/:assetId/import-github`
- `dns_txt`: `POST /v1/assets/:id/ownership/dns` body `{ "action": "start" }` then `"verify"` after TXT
- `signed_message`: `POST /v1/assets/:id/ownership/sig` (EOA `personal_sign`; message binds tenantId, chainId, address)
- `demo_flag`: `POST /v1/assets/:id/ownership/demo` — only if `OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS=true` (not for pilots)

## GitHub allowlist import (Prompt 25)

Operator: `OMNIVIGIL_SOURCE_REPO_ALLOWLIST=github.com/<owner>/<repo>` (single github.com repo).

Customer: create a `web_app` asset, then `POST /v1/projects/:projectId/assets/:assetId/import-github` `{ "ref": "main" }`. Optional `url` must match the allowlist. Server clones, sets `github_admin`, enqueues `orchestrated`. Counts against the 20-scan window (`429` `scan_quota`). Import uses an existing asset; the 10-asset cap is on `POST .../assets`.

## Export

- SARIF (Prompt 22): `POST /v1/reports` `{ "projectId": "<uuid>", "format": "sarif" }` (`report:create`), then `GET /v1/reports/:id/download` (`report:read`)
- Audit (Prompt 21): `GET /v1/audit/export?from=<ISO>&to=<ISO>&cursor=` (`audit:read`, owner|admin). Default 30d, max 90d.

## Quota envelope

- 20th+ scan in 24h: HTTP 429 `{ "error": { "code": "scan_quota", "message": "scan_quota" } }`
- 11th live asset: HTTP 409 `{ "error": { "code": "asset_quota", "message": "asset_quota" } }`

## Day 14 disable

`TenantStatus` is `active` | `suspended`. Non-active tenants get HTTP 403 `tenant_disabled` on login/OIDC after the grace window. Within 7 days of `suspendedAt`, the owner may still authenticate and call `GET /v1/tenant/export`. Scans, import-github, and ingest stay 403 while suspended. Hard delete of tenant data is a later legal-hold process (not this prompt).

- Owner: `PATCH /v1/tenants/:id/status` `{ "status": "suspended" }` → response includes `exportHint`
- Owner export: `GET /v1/tenant/export` (JSON; findings capped at 10_000; oversize → 413)
- SQL (table-owner): `UPDATE tenants SET status = 'suspended', suspended_at = now() WHERE id = '<uuid>';`

Do not NULL `pilot_ends_at` to end the trial (that would lift quotas if the tenant is reactivated).
