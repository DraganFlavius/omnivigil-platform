# Assert production DATABASE_URL uses omnivigil_app

Row Level Security is `FORCE`d on tenant-scoped tables. The table owner and superusers bypass it unless they are `NOBYPASSRLS`. Production API and worker processes refuse to boot unless `DATABASE_URL` is this role (see `assertProductionIdentity`).

## Production DATABASE_URL

```
postgresql://omnivigil_app:<pwd>@<host>:5432/omnivigil?schema=public
```

Role attributes: `NOBYPASSRLS`, no `SUPERUSER`. Table owner (`omnivigil` / RDS master) is a separate admin role used **only** for migrations (`prisma migrate deploy` from a CI job or migrate container), **not** from the serving process.

## Checklist (production)

1. Role `omnivigil_app` exists with `NOBYPASSRLS` (migration `20260917130000_force_rls`).
2. `DATABASE_URL` for API and worker is LOGIN role `omnivigil_app`. It must **not** be `postgres`, `omnivigil`, `root`, or `supabase_admin`.
3. Confirm: `SELECT current_user, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user;` → user `omnivigil_app`, `rolsuper = false`, `rolbypassrls = false`.
4. `GRANT EXECUTE` on `claim_next_scan` / `claim_scan_by_id` is **only** `omnivigil_app` (`REVOKE … FROM PUBLIC`).
5. Optional: `OMNIVIGIL_APP_DATABASE_URL` in CI points at this role so tenant-a vs tenant-b RLS tests run instead of skip.
6. `NODE_ENV=production` or `OMNIVIGIL_REQUIRE_APP_ROLE=true` enables the boot hard-stop. Dev/test docker owner URL remains valid when those are unset.

Migrations may still run as the table owner. Application runtimes must not.
