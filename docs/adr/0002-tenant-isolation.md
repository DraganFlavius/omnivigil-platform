# ADR 0002: Tenant isolation

- Status: Accepted
- Date: 2026-09-15

## Context

OmniVigil is multi-tenant from the first commit. A missed `WHERE tenant_id = …` is a cross-tenant data leak — an unacceptable failure mode for a vulnerability platform.

## Decision

Use **defense in depth**:

1. Every tenant-scoped row carries `tenant_id` (UUID, indexed, foreign-keyed to `tenants`).
2. The authenticated principal's `tenantId` is the only tenant used for authorization. Clients cannot select another tenant.
3. Repositories always include that `tenantId` in queries.
4. PostgreSQL RLS policies compare `tenant_id` to `app.current_tenant_id`. Session state is set with `SET LOCAL` inside `PrismaService.withTenant`.
5. Findings and scans are not deleted; they are audit records. Soft delete is reserved for inventory and identity.

## Consequences

- Request handling for tenant data should go through `withTenant` so RLS and the application filter agree.
- The local superuser/table-owner role bypasses RLS unless `FORCE ROW LEVEL SECURITY` is set. Superusers still bypass FORCE RLS.
- Production `DATABASE_URL` MUST use a LOGIN role that inherits `omnivigil_app` (`NOBYPASSRLS`), not the table owner. See migration `20260917130000_force_rls`.
- Cross-tenant platform administration is intentionally absent in the foundation.
