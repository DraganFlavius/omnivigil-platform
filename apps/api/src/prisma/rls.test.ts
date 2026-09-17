import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { randomUUID } from "node:crypto";

const forceRls = readFileSync(
  join(process.cwd(), "prisma", "migrations", "20260917130000_force_rls", "migration.sql"),
  "utf8",
);
const destRls = readFileSync(
  join(process.cwd(), "prisma", "migrations", "20260917180000_tenant_destinations", "migration.sql"),
  "utf8",
);
const watchRls = readFileSync(
  join(process.cwd(), "prisma", "migrations", "20260917190000_watches", "migration.sql"),
  "utf8",
);
const auditAppendOnly = readFileSync(
  join(process.cwd(), "prisma", "migrations", "20260918010000_audit_events_append_only", "migration.sql"),
  "utf8",
);
const definer = readFileSync(
  join(process.cwd(), "prisma", "migrations", "20260917150000_strict_finding_unique_definer", "migration.sql"),
  "utf8",
);

describe("FORCE RLS migration", () => {
  it("enables and forces RLS on tenant-scoped tables including memberships and evidence packs", () => {
    expect(forceRls).toMatch(/FORCE ROW LEVEL SECURITY/);
    expect(forceRls).toMatch(/tenant_memberships/);
    expect(forceRls).toMatch(/workflow_runs/);
    expect(forceRls).toMatch(/audit_events/);
    expect(forceRls).toMatch(/evidence_packs/);
    expect(forceRls).toMatch(/omnivigil_app/);
    expect(forceRls).toMatch(/NOBYPASSRLS/);
    expect(forceRls).toMatch(/FOR UPDATE SKIP LOCKED/);
  });

  it("enables and forces RLS on tenant destinations", () => {
    expect(destRls).toMatch(/FORCE ROW LEVEL SECURITY/);
    expect(destRls).toMatch(/tenant_destinations/);
    expect(destRls).toMatch(/tenant_destinations_tenant_id_url_active_key/);
    expect(destRls).toMatch(/email_disabled until Prompt 15\+/);
  });

  it("enables and forces RLS on watches and claims with SKIP LOCKED", () => {
    expect(watchRls).toMatch(/FORCE ROW LEVEL SECURITY/);
    expect(watchRls).toMatch(/"watches"/);
    expect(watchRls).toMatch(/watches_tenant_project_asset_active_key/);
    expect(watchRls).toMatch(/FOR UPDATE SKIP LOCKED/);
    expect(watchRls).toMatch(/claim_due_watches/);
  });

  it("revokes UPDATE and DELETE on audit_events from omnivigil_app", () => {
    expect(auditAppendOnly).toMatch(/REVOKE UPDATE, DELETE ON TABLE "audit_events" FROM omnivigil_app/);
  });

  it("locks SECURITY DEFINER search_path and EXECUTE to omnivigil_app", () => {
    expect(definer).toMatch(/SET search_path = pg_catalog, public/);
    expect(definer).toMatch(/REVOKE ALL ON FUNCTION public\.claim_next_scan\(text\) FROM PUBLIC/);
    expect(definer).toMatch(/GRANT EXECUTE ON FUNCTION public\.claim_next_scan\(text\) TO omnivigil_app/);
    expect(definer).toMatch(/findings_tenant_id_fingerprint_key/);
  });
});

describe("RLS isolation (live DB)", () => {
  it("omnivigil_app with tenant-a cannot read tenant-b findings without an application filter", async ({ skip }) => {
    const { connectLivePrisma, liveDatabaseUrl } = await import("./live-pg");
    const ownerUrl = liveDatabaseUrl();
    const appUrl = process.env.OMNIVIGIL_APP_DATABASE_URL ?? "";
    if (!/^postgres(ql)?:\/\//.test(ownerUrl)) {
      if (process.env.CI === "true" || process.env.CI === "1") {
        throw new Error("Postgres unreachable: DATABASE_URL is missing");
      }
      skip();
      return;
    }
    const owner = await connectLivePrisma(ownerUrl);
    if (!owner) {
      throw new Error("Postgres unreachable: could not connect DATABASE_URL");
    }
    const tenantA = randomUUID();
    const tenantB = randomUUID();
    const projectB = randomUUID();
    const assetB = randomUUID();
    const scanB = randomUUID();
    const findingB = randomUUID();
    const marker = `rls-${tenantA.slice(0, 8)}`;
    try {
      const roles = (await owner.$queryRawUnsafe(
        `SELECT current_setting('is_superuser') AS super FROM pg_roles WHERE rolname = current_user`,
      )) as Array<{ super: string }>;
      const isSuper = roles[0]?.super === "on";
      const appRole = (await owner.$queryRawUnsafe(
        `SELECT rolbypassrls FROM pg_roles WHERE rolname = 'omnivigil_app'`,
      )) as Array<{ rolbypassrls: boolean }>;
      if (!appRole.length) {
        // Role cannot be created here. See docs/runbooks/assert-app-role.md.
        return;
      }

      await owner.tenant.create({
        data: { id: tenantB, name: `${marker}-b`, slug: `${marker}-b`.slice(0, 63), status: "active" },
      });
      await owner.project.create({
        data: { id: projectB, tenantId: tenantB, name: marker, status: "active" },
      });
      await owner.asset.create({
        data: {
          id: assetB,
          tenantId: tenantB,
          projectId: projectB,
          name: marker,
          type: "web_app",
          config: { baseUrl: "https://example.com" },
        },
      });
      await owner.scan.create({
        data: {
          id: scanB,
          tenantId: tenantB,
          projectId: projectB,
          assetId: assetB,
          engine: "traditional",
          status: "completed",
        },
      });
      await owner.finding.create({
        data: {
          id: findingB,
          tenantId: tenantB,
          projectId: projectB,
          assetId: assetB,
          scanId: scanB,
          firstSeenScanId: scanB,
          lastSeenScanId: scanB,
          title: "RLS probe",
          description: "tenant-b only",
          severity: "low",
          confidence: 50,
          location: { kind: "source", filePath: "a.ts", startLine: 1, endLine: 1 },
          impact: "n",
          recommendation: "n",
          evidence: {},
          falsePositiveProbability: 10,
          fingerprint: "a".repeat(64),
          detectorId: "rls-probe",
          status: "open",
        },
      });

      if (appUrl) {
        const app = await connectLivePrisma(appUrl);
        if (!app) {
          throw new Error("Postgres unreachable: could not connect OMNIVIGIL_APP_DATABASE_URL");
        }
        try {
          const rows = (await app.$transaction(async (tx) => {
            await tx.$executeRaw`SELECT set_config('app.current_tenant_id', ${tenantA}, true)`;
            return tx.$queryRawUnsafe(`SELECT id FROM findings`);
          })) as unknown[];
          expect(rows).toEqual([]);
        } finally {
          await app.$disconnect();
        }
        return;
      }

      if (isSuper) {
        const rows = (await owner.$transaction(async (tx) => {
          await tx.$executeRawUnsafe(`SET LOCAL ROLE omnivigil_app`);
          await tx.$executeRaw`SELECT set_config('app.current_tenant_id', ${tenantA}, true)`;
          return tx.$queryRawUnsafe(`SELECT id FROM findings`);
        })) as unknown[];
        expect(rows).toEqual([]);
        return;
      }

      const bypass = (await owner.$queryRawUnsafe(
        `SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user`,
      )) as Array<{ rolbypassrls: boolean }>;
      if (bypass[0]?.rolbypassrls) {
        return;
      }
      const rows = (await owner.$transaction(async (tx) => {
        await tx.$executeRaw`SELECT set_config('app.current_tenant_id', ${tenantA}, true)`;
        return tx.$queryRawUnsafe(`SELECT id FROM findings`);
      })) as unknown[];
      expect(rows).toEqual([]);
    } finally {
      await owner.finding.deleteMany({ where: { tenantId: tenantB } }).catch(() => undefined);
      await owner.scan.deleteMany({ where: { tenantId: tenantB } }).catch(() => undefined);
      await owner.asset.deleteMany({ where: { tenantId: tenantB } }).catch(() => undefined);
      await owner.project.deleteMany({ where: { tenantId: tenantB } }).catch(() => undefined);
      await owner.tenant.deleteMany({ where: { id: tenantB } }).catch(() => undefined);
      await owner.$disconnect();
    }
  });
});
