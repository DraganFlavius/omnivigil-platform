import { describe, expect, it } from "vitest";
import {
  CLAIM_DUE_WATCHES_CALL,
  CLAIM_DUE_WATCHES_SQL,
  MAX_SCHEDULED_COMPLETED_PER_HOUR,
  claimDueWatches,
  decideScheduledEnqueue,
} from "./watch-schedule";
import { WatchSchedulerService } from "./watch-scheduler.service";
import type { ClaimedWatch } from "./watch-schedule";

describe("watch claim SQL", () => {
  it("claim SQL joins tenants and requires status active", () => {
    expect(CLAIM_DUE_WATCHES_SQL).toMatch(/FOR UPDATE(?: OF \w+)? SKIP LOCKED/);
    expect(CLAIM_DUE_WATCHES_SQL).toMatch(/next_run_at <= pg_catalog\.now\(\)/);
    expect(CLAIM_DUE_WATCHES_SQL).toMatch(/INNER JOIN public\.tenants/);
    expect(CLAIM_DUE_WATCHES_SQL).toMatch(/t\.status = 'active'/);
    expect(CLAIM_DUE_WATCHES_CALL).toContain("claim_due_watches");
  });
});

describe("scheduled enqueue policy", () => {
  it("skips when a scheduled scan is already queued or running", () => {
    expect(decideScheduledEnqueue({ hasInflight: true, completedLastHour: 0 })).toBe("skipped_inflight");
  });

  it(`rate-limits at ${MAX_SCHEDULED_COMPLETED_PER_HOUR} completed scheduled scans per hour`, () => {
    expect(decideScheduledEnqueue({ hasInflight: false, completedLastHour: 2 })).toBe("rate_limited");
    expect(decideScheduledEnqueue({ hasInflight: false, completedLastHour: 1 })).toBe("enqueue");
  });
});

describe("concurrent watch claims", () => {
  it("two workers do not receive the same claimed watch id", async () => {
    const queue: ClaimedWatch[] = [
      {
        id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        tenantId: "11111111-1111-4111-8111-111111111111",
        projectId: "22222222-2222-4222-8222-222222222222",
        assetId: null,
        cadence: "hourly",
        createdBy: "33333333-3333-4333-8333-333333333333",
        nextRunAt: new Date(),
      },
    ];
    let chain = Promise.resolve();
    const db = {
      $queryRawUnsafe: async () => {
        const next = chain.then(async () => {
          await new Promise((resolve) => setTimeout(resolve, 5));
          const row = queue.shift();
          return row
            ? [
                {
                  id: row.id,
                  tenant_id: row.tenantId,
                  project_id: row.projectId,
                  asset_id: row.assetId,
                  cadence: row.cadence,
                  created_by: row.createdBy,
                  next_run_at: row.nextRunAt,
                },
              ]
            : [];
        });
        chain = next.then(
          () => undefined,
          () => undefined,
        );
        return next;
      },
    };
    const [a, b] = await Promise.all([claimDueWatches(db, 1), claimDueWatches(db, 1)]);
    const ids = [...a, ...b].map((row) => row.id);
    expect(ids).toHaveLength(1);
    expect(new Set(ids).size).toBe(1);
  });
});

describe("WatchSchedulerService", () => {
  const watch: ClaimedWatch = {
    id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    tenantId: "11111111-1111-4111-8111-111111111111",
    projectId: "22222222-2222-4222-8222-222222222222",
    assetId: "44444444-4444-4444-8444-444444444444",
    cadence: "hourly",
    createdBy: "33333333-3333-4333-8333-333333333333",
    nextRunAt: new Date(),
  };

  it("does not insert a scan when one is already queued for that asset", async () => {
    let created = 0;
    let lastStatus: string | undefined;
    const prisma = {
      withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
        fn({
          tenant: { findFirst: async () => ({ status: "active" }) },
          scan: {
            findFirst: async () => ({ id: "existing-queued" }),
            count: async () => 0,
            create: async () => {
              created += 1;
              return { id: "new-scan" };
            },
          },
          project: { findFirst: async () => ({ id: watch.projectId }) },
          asset: { findFirst: async () => ({ id: watch.assetId }) },
          watch: {
            update: async ({ data }: { data: { lastStatus?: string } }) => {
              lastStatus = data.lastStatus;
              return {};
            },
          },
        } as never),
    };
    const scheduler = new WatchSchedulerService(prisma as never);
    await scheduler.processClaimed(watch);
    expect(created).toBe(0);
    expect(lastStatus).toBe("skipped_inflight");
  });
});

describe("postgres SKIP LOCKED watches (live)", () => {
  it("two concurrent claims return at most one row for a single due watch", async ({ skip }) => {
    const { connectLivePrisma, liveDatabaseUrl, newLiveIds } = await import("../../prisma/live-pg");
    const ownerUrl = liveDatabaseUrl();
    if (!/^postgres(ql)?:\/\//.test(ownerUrl)) {
      if (process.env.CI === "true" || process.env.CI === "1") {
        throw new Error("Postgres unreachable: DATABASE_URL is missing");
      }
      skip();
      return;
    }
    const prisma = await connectLivePrisma(ownerUrl);
    if (!prisma) {
      throw new Error("Postgres unreachable: could not connect DATABASE_URL");
    }
    try {
      await prisma.$queryRawUnsafe("SELECT 1 FROM watches LIMIT 0");
    } catch {
      skip();
      await prisma.$disconnect();
      return;
    }
    const ids = newLiveIds();
    const marker = `watch-itest-${ids.tenantId.slice(0, 8)}`;
    const watchId = ids.scanA;
    try {
      await prisma.tenant.create({
        data: { id: ids.tenantId, name: marker, slug: marker.slice(0, 63), status: "active" },
      });
      await prisma.project.create({
        data: { id: ids.projectId, tenantId: ids.tenantId, name: marker, status: "active" },
      });
      await prisma.watch.create({
        data: {
          id: watchId,
          tenantId: ids.tenantId,
          projectId: ids.projectId,
          cadence: "hourly",
          nextRunAt: new Date(Date.now() - 60_000),
          createdBy: ids.tenantId,
        },
      });
      const [a, b] = await Promise.all([claimDueWatches(prisma, 10), claimDueWatches(prisma, 10)]);
      const claimed = [...a, ...b];
      expect(claimed).toHaveLength(1);
      expect(claimed[0]?.id).toBe(watchId);
    } finally {
      await prisma.watch.deleteMany({ where: { tenantId: ids.tenantId } });
      await prisma.project.deleteMany({ where: { tenantId: ids.tenantId } });
      await prisma.tenant.deleteMany({ where: { id: ids.tenantId } });
      await prisma.$disconnect();
    }
  });
});
