# Secret rotation (serving keys)

Never commit rotated values. Never print them in logs. Boot refuses `.env.example` and toy substrings when `NODE_ENV=production`.

## JWT (`OMNIVIGIL_JWT_SECRET`)

Rotate the value and roll API/worker. All sessions die at TTL expiry (default 900s). This prompt does not dual-key JWTs: after rotation, existing access tokens fail signature verification once you deploy.

## API-key pepper (`OMNIVIGIL_API_KEY_PEPPER`)

Stored API keys are HMAC-SHA256(pepper, raw_key). Rotating the pepper means **existing hashes no longer verify**. Tenants must mint new keys; revoke old rows. Do not build pepper versioning in this pass.

## Destination envelope (same pepper)

Webhook shared secrets are AES-GCM wrapped with a key derived from the API-key pepper. Rotating that pepper without a dual-key/rewrap step requires downtime (or a documented dual-key follow-up). Do not rewrap here unless already implemented.

## Evidence HMAC (`OMNIVIGIL_EVIDENCE_HMAC_KEY`)

New packs sign with the new key. Keep the previous key offline if auditors must re-verify old packs.

## Procedure

1. Write the new value in Vault / AWS SM (new version). Do not put it in git or chat.
2. Roll serving pods. `hydrateSecretsFromManager()` loads refs at boot; `assertProductionIdentity` then runs.
3. Pepper rotation: owners create new API keys.
4. Record `secrets.rotate` in the change ticket / SIEM (no API today).
