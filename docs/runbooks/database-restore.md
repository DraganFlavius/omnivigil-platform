# Database restore runbook

PostgreSQL 16 is the system of record. Audit events are append-only; a restore must not replay `UPDATE`/`DELETE` against `audit_events`.

## Backup (production)

- Continuous WAL archiving + nightly `pg_basebackup`.
- Verify: `pg_waldump` on the latest segment; restore drill quarterly.

## Logical dump (air-gap / lab)

```bash
pg_dump --format=custom --file=omnivigil.dump "$DATABASE_URL"
```

## Restore

1. Stop API replicas (`kubectl scale deploy/omnivigil-api --replicas=0`).
2. Restore:

```bash
pg_restore --clean --if-exists --no-owner --dbname="$DATABASE_URL" omnivigil.dump
```

3. `pnpm db:migrate` / `prisma migrate deploy` to apply any migrations newer than the dump.
4. `SELECT count(*) FROM audit_events;` — must be >= pre-incident count if the dump is newer than the incident.
5. Scale API back. Hit `/ready`.
6. Record `retention.purge` / `settings.update` as applicable. Never delete `audit_events`.
