# Audit export

`GET /v1/audit/export?from=ISO&to=ISO&cursor=` — owner or admin (`audit:read`). Analyst and viewer: 403.

Default window: last 30 days. Maximum: 90 days (HTTP 422 if longer). Page size 200. Cursor is opaque.

Response JSON: `{ items, nextCursor, from, to, tenantId, exportedAt, sha256 }`. `sha256` is hex SHA-256 of canonical JSON (sorted keys) of `items`. The auditor hashes their copy; this is not a KMS signature.

Rows live in `audit_events`. Application code must not UPDATE or DELETE them. Writers INSERT only.

Migration `20260918010000_audit_events_append_only` revokes UPDATE and DELETE on `audit_events` from `omnivigil_app`. Residual: the table-owner / superuser role (and tests using that URL) can still DELETE; `DEFAULT PRIVILEGES` still grant DELETE on future tables — this revoke is table-specific.

Never store raw secrets, JWT, HMAC, or secrets-hardcoded snippets in audit metadata.
