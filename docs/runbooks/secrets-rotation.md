# Secrets rotation runbook

Secrets live in HashiCorp Vault KV v2 or AWS Secrets Manager. Kubernetes holds references only.

| Secret | Env / ref | Notes |
| --- | --- | --- |
| JWT HMAC | `OMNIVIGIL_JWT_SECRET` / `OMNIVIGIL_JWT_SECRET_REF` | 32+ bytes. Rotation invalidates sessions at TTL (default 900s). |
| API-key pepper | `OMNIVIGIL_API_KEY_PEPPER` / `OMNIVIGIL_API_KEY_PEPPER_REF` | Rotation **invalidates all API keys**. Re-issue to owners. |
| Evidence HMAC | `OMNIVIGIL_EVIDENCE_HMAC_KEY` | Does not invalidate stored packs; new packs sign with the new key. Keep old key if auditors will re-verify. |
| Vault token | `OMNIVIGIL_VAULT_TOKEN` | AppRole recommended; never a root token. |
| Webhook secrets | per-endpoint HMAC | Rotate by recreating the git webhook endpoint. |

## Procedure

1. Write the new value in Vault/AWS SM (new version).
2. Roll API pods (`kubectl rollout restart deploy/omnivigil-api`). `hydrateSecretsFromManager()` loads the new version at boot.
3. Confirm `/ready` and a successful login.
4. For pepper rotation: owners create new API keys; revoke old rows.
5. Append audit `secrets.rotate` (operator process — not an API today; record in the change ticket and SIEM).

Never commit rotated values. Never log them. `redact()` in `@omnivigil/secrets` is for paths only.
