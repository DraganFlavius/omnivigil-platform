# Postgres backup / restore

Dumps use the **table owner** (`MIGRATE_DATABASE_URL` / `omnivigil`), never `omnivigil_app`. Serving stays on `omnivigil_app` after restore. Backups contain findings and tenant data — treat as confidential.

## When to dump

Before risky migrations, tenant offboard exports you still keep offline, or scheduled operator snapshots. Prefer a quiet window (no long-running scans).

## Dump

```bash
export MIGRATE_DATABASE_URL='postgresql://omnivigil:…@host:5432/omnivigil?schema=public'
./scripts/backup.sh          # → artifacts/backups/omnivigil-YYYYMMDDHHMM.sql.gz
./scripts/backup.sh --dry-run
```

Exits 1 if the URL user is `omnivigil_app`.

## Restore

Target an empty database as owner, then bring the stack up on the app role:

```bash
export MIGRATE_DATABASE_URL='postgresql://omnivigil:…@host:5432/omnivigil?schema=public'
./scripts/restore.sh artifacts/backups/omnivigil-YYYYMMDDHHMM.sql.gz
# script prints: run migrate if needed; serve as omnivigil_app
```

Do not point API/worker `DATABASE_URL` at the owner. After restore, run `prisma migrate deploy` as owner if the dump predates current migrations, then serve with `omnivigil_app` (compose / prod).

Never commit dump files under `artifacts/backups/`.
