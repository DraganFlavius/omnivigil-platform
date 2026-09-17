# HMAC ingest (external engines)

External analysis binaries POST signed findings to `POST /v1/ingest/findings`. They must not import Prisma. Tenant is the ingest key, never the JSON body.

Signature string: `hex(hmac-sha256(secret, timestamp + "." + rawBody))` with headers `X-Omnivigil-Ingest-Key` (public `ovk_` prefix), `X-Omnivigil-Timestamp` (unix seconds, ±300s), `X-Omnivigil-Signature`. Persist reuses `upsertFindingDraft` (Prompt 6.1). Replay of `(keyId, ts, bodyHash)` is an in-memory Map with a 10-minute TTL — multi-replica needs Redis SETNX+TTL later; this prompt does not add Redis.
