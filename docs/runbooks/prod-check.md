# Production env fail-closed checklist

Run `pnpm prod:check --env <dry-run.env>` (or `PROD_CHECK_ENV=<file> pnpm prod:check`) before promoting a production-shaped environment, and in CI after the API build. The script reads **only** that file. It does not load live `.env`, Vault, AWS SM, or job secrets, and it does not start the API.

## When to run

- After changing `DATABASE_URL` role, JWT/pepper/envelope keys, OIDC, or `OMNIVIGIL_SOURCE_REPO_ALLOWLIST`.
- In GitHub Actions `verify`, after `pnpm --filter @omnivigil/api build` (engine-child must exist).

## What FAIL means

Exit 1: that env would boot unsafe (wrong DB user, toy/example secrets, `OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS=true`, OIDC redirect not https, allowlist host not github.com or a raw IP, `NODE_ENV` not production, or missing `apps/api/dist/engine-child.js` when CI/`--require-engine-child` is set). Do not skip the check.

WARN with exit 0: OIDC issuer unset (allowed), engine-child missing in a local dry-run before build, or `OMNIVIGIL_SANDBOX_FALLBACK=host` when `NODE_ENV=production`.

## Migrations

This checklist does not run SQL. Migrations still use the table-owner role (`omnivigil`) in a **separate** migrate job. Serving processes must use `omnivigil_app`.

## Dry-run file

Start from `scripts/fixtures/prod-check.good.env`. Substitute dummy strings only. Never point `prod:check` at live production secrets.
