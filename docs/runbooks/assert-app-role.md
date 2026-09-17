# Assert production DATABASE_URL uses omnivigil_app

Row Level Security is `FORCE`d on tenant-scoped tables. The table owner and superusers bypass it unless they are `NOBYPASSRLS`.

## Checklist (production)

1. Role `omnivigil_app` exists with `NOBYPASSRLS` (migration `20260917130000_force_rls`).
2. `DATABASE_URL` for API and worker is a LOGIN role that **is** `omnivigil_app` or `INHERIT`s it. It must **not** be the table owner (`omnivigil` / migrator) and must **not** be a superuser.
3. Confirm: `SELECT current_user, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user;` → `rolsuper = false`, `rolbypassrls = false`.
4. `GRANT EXECUTE` on `claim_next_scan` / `claim_scan_by_id` is **only** `omnivigil_app` (`REVOKE … FROM PUBLIC`).
5. Optional: `OMNIVIGIL_APP_DATABASE_URL` in CI points at this role so tenant-a vs tenant-b RLS tests run instead of skip.

Migrations may still run as the table owner. Application runtimes must not.
