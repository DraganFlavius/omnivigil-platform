import { describe, expect, it } from "vitest";
import {
  CLAIM_NEXT_SCAN_SQL,
  CLAIM_SCAN_BY_ID_SQL,
  MAX_SCAN_ATTEMPTS,
  claimNextScan,
  decideScanFailureStatus,
  runClaimedDrain,
  workerId,
  type ClaimedScan,
} from "./scan-lease";

describe("scan lease SQL", () => {
  it("claims with FOR UPDATE SKIP LOCKED ordered by priority then created_at", () => {
    expect(CLAIM_NEXT_SCAN_SQL).toMatch(/FOR UPDATE SKIP LOCKED/);
    expect(CLAIM_NEXT_SCAN_SQL).toMatch(/ORDER BY priority_weight DESC, created_at ASC/);
    expect(CLAIM_NEXT_SCAN_SQL).toMatch(/lease_until = now\(\) \+ interval '2 minutes'/);
    expect(CLAIM_SCAN_BY_ID_SQL).toMatch(/status = 'queued'/);
  });

  it("retries until maxAttempts then fails", () => {
    expect(decideScanFailureStatus(1, MAX_SCAN_ATTEMPTS)).toBe("queued");
    expect(decideScanFailureStatus(2, MAX_SCAN_ATTEMPTS)).toBe("queued");
    expect(decideScanFailureStatus(3, MAX_SCAN_ATTEMPTS)).toBe("failed");
  });

  it("identifies the worker as hostname + pid", () => {
    expect(workerId(4242, "scan-host")).toBe("scan-host:4242");
  });
});

describe("concurrent drainOnce", () => {
  it("two concurrent drainOnce() calls never execute the same scanId", async () => {
    const queue: ClaimedScan[] = [
      {
        id: "11111111-1111-4111-8111-111111111111",
        tenantId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        createdBy: null,
        attempts: 1,
      },
      {
        id: "22222222-2222-4222-8222-222222222222",
        tenantId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        createdBy: null,
        attempts: 1,
      },
    ];
    let chain = Promise.resolve();
    const claim = (): Promise<ClaimedScan | null> => {
      const next = chain.then(async () => {
        await new Promise((resolve) => setTimeout(resolve, 5));
        return queue.shift() ?? null;
      });
      chain = next.then(
        () => undefined,
        () => undefined,
      );
      return next;
    };
    const executed: string[] = [];
    const execute = async (scan: ClaimedScan) => {
      await new Promise((resolve) => setTimeout(resolve, 20));
      executed.push(scan.id);
    };
    await Promise.all([runClaimedDrain(claim, execute), runClaimedDrain(claim, execute)]);
    expect(executed).toHaveLength(2);
    expect(new Set(executed).size).toBe(2);
  });

  it("mocked SKIP LOCKED SQL is used by claimNextScan", async () => {
    const seen: string[] = [];
    const db = {
      $queryRawUnsafe: async (sql: string, ...values: unknown[]) => {
        seen.push(sql);
        expect(sql).toContain("claim_next_scan");
        expect(values[0]).toBe("worker-a:1");
        return [];
      },
    };
    await expect(claimNextScan(db, "worker-a:1")).resolves.toBeNull();
    expect(seen[0]).toContain("claim_next_scan");
  });
});

describe("postgres SKIP LOCKED (live)", () => {
  it("two concurrent claim loops return distinct scan ids", async ({ skip }) => {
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
    const ids = newLiveIds();
    const marker = `lease-itest-${ids.tenantId.slice(0, 8)}`;
    try {
      await prisma.tenant.create({
        data: { id: ids.tenantId, name: marker, slug: marker.slice(0, 63), status: "active" },
      });
      await prisma.project.create({
        data: {
          id: ids.projectId,
          tenantId: ids.tenantId,
          name: marker,
          status: "active",
        },
      });
      await prisma.scan.create({
        data: {
          id: ids.scanA,
          tenantId: ids.tenantId,
          projectId: ids.projectId,
          engine: "blockchain",
          status: "queued",
          priorityWeight: 9,
        },
      });
      await prisma.scan.create({
        data: {
          id: ids.scanB,
          tenantId: ids.tenantId,
          projectId: ids.projectId,
          engine: "blockchain",
          status: "queued",
          priorityWeight: 9,
        },
      });
      const [a, b] = await Promise.all([
        claimNextScan(prisma, `itest-a:${ids.tenantId.slice(0, 8)}`),
        claimNextScan(prisma, `itest-b:${ids.tenantId.slice(0, 8)}`),
      ]);
      expect(a?.id).toBeTruthy();
      expect(b?.id).toBeTruthy();
      expect(a!.id).not.toBe(b!.id);
      expect([ids.scanA, ids.scanB]).toEqual(expect.arrayContaining([a!.id, b!.id]));
    } finally {
      await prisma.scan.deleteMany({ where: { tenantId: ids.tenantId } });
      await prisma.project.deleteMany({ where: { tenantId: ids.tenantId } });
      await prisma.tenant.deleteMany({ where: { id: ids.tenantId } });
      await prisma.$disconnect();
    }
  });
});
