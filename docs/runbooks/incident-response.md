# Incident response runbook

## Severity

| Sev | Examples |
| --- | --- |
| 1 | Tenant data visible across tenants; secret material in logs; sandbox escape |
| 2 | Auth bypass for a single tenant; evidence-pack HMAC mismatch |
| 3 | Scan pipeline outage; rate limiter false positives |

## Immediate actions (Sev 1–2)

1. Rotate JWT secret and API-key pepper via Vault/AWS SM (see [secrets-rotation.md](secrets-rotation.md)). Existing JWTs die at TTL.
2. Revoke API keys: `DELETE /v1/auth/api-keys/:id` for the tenant, or `UPDATE api_keys SET revoked_at = now()`.
3. Set tenant `status = suspended` if the blast radius is that tenant only.
4. Snapshot PostgreSQL (do not VACUUM FULL audit tables).
5. Preserve analyzer sandbox logs (`kubectl logs` / journald). Do not re-run untrusted source until the jail is confirmed.

## Containment checks

- Confirm RLS: `SHOW row_security;` and `SELECT current_setting('app.current_tenant_id', true);`
- Confirm no secret env in analyzer processes: `/proc/<pid>/environ` must lack `OMNIVIGIL_JWT_SECRET`.
- Search logs for unredacted `Bearer` tokens (Pino should already redact).

## Communication

Notify the owning tenant only. Do not publish finding details. Do not attach exploit evidence to tickets.

## Recovery

Restore from backup if integrity is in doubt ([database-restore.md](database-restore.md)). Re-issue owner credentials. File an audit event `settings.update` after rotation.
