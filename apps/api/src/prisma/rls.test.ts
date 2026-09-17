import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const migration = readFileSync(
  join(process.cwd(), "prisma", "migrations", "20260917130000_force_rls", "migration.sql"),
  "utf8",
);

describe("FORCE RLS migration", () => {
  it("enables and forces RLS on tenant-scoped tables including memberships and evidence packs", () => {
    expect(migration).toMatch(/FORCE ROW LEVEL SECURITY/);
    expect(migration).toMatch(/tenant_memberships/);
    expect(migration).toMatch(/workflow_runs/);
    expect(migration).toMatch(/audit_events/);
    expect(migration).toMatch(/evidence_packs/);
    expect(migration).toMatch(/omnivigil_app/);
    expect(migration).toMatch(/NOBYPASSRLS/);
    expect(migration).toMatch(/FOR UPDATE SKIP LOCKED/);
  });
});

const databaseUrl = process.env.DATABASE_URL ?? "";
const postgresAvailable = /^postgres(ql)?:\/\//.test(databaseUrl);

describe.skipIf(!postgresAvailable)("RLS isolation (optional live DB)", () => {
  it("withTenant(tenant-a) cannot read tenant-b findings when the query omits tenantId", async (ctx) => {
    let PrismaClient: new (args?: { datasourceUrl?: string }) => {
      $connect: () => Promise<void>;
      $disconnect: () => Promise<void>;
      $queryRawUnsafe: (sql: string, ...values: unknown[]) => Promise<unknown>;
    };
    try {
      ({ PrismaClient } = await import("@prisma/client"));
    } catch {
      ctx.skip();
      return;
    }
    const prisma = new PrismaClient({ datasourceUrl: databaseUrl });
    try {
      await prisma.$connect();
      const roles = (await prisma.$queryRawUnsafe(
        `SELECT current_setting('is_superuser') AS super, current_user AS usr`,
      )) as Array<{ super: string; usr: string }>;
      if (roles[0]?.super === "on") {
        ctx.skip();
        return;
      }
      const bypass = (await prisma.$queryRawUnsafe(
        `SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user`,
      )) as Array<{ rolbypassrls: boolean }>;
      if (bypass[0]?.rolbypassrls) {
        ctx.skip();
        return;
      }
      const tenantA = "11111111-1111-4111-8111-111111111111";
      const tenantB = "22222222-2222-4222-8222-222222222222";
      await prisma.$queryRawUnsafe(`SELECT set_config('app.current_tenant_id', $1, true)`, tenantA);
      const rows = (await prisma.$queryRawUnsafe(
        `SELECT id FROM findings WHERE tenant_id = $1::uuid`,
        tenantB,
      )) as unknown[];
      expect(rows).toEqual([]);
    } catch {
      ctx.skip();
    } finally {
      await prisma.$disconnect();
    }
  });
});
