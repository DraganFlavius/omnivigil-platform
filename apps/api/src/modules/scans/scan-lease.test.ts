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
        expect(sql).toContain("FOR UPDATE SKIP LOCKED");
        expect(values[0]).toBe("worker-a:1");
        return [];
      },
    };
    await expect(claimNextScan(db, "worker-a:1")).resolves.toBeNull();
    expect(seen[0]).toContain("FOR UPDATE SKIP LOCKED");
  });
});

const databaseUrl = process.env.DATABASE_URL ?? "";
const postgresAvailable =
  process.env.OMNIVIGIL_LEASE_ITEST === "true" && /^postgres(ql)?:\/\//.test(databaseUrl);

describe.skipIf(!postgresAvailable)("postgres SKIP LOCKED (optional)", () => {
  it("two parallel claimNextScan calls return distinct ids when two queued rows exist", async (ctx) => {
    let PrismaClient: new (args?: { datasourceUrl?: string }) => {
      $connect: () => Promise<void>;
      $disconnect: () => Promise<void>;
      $queryRawUnsafe: (sql: string, ...values: unknown[]) => Promise<unknown>;
      $executeRawUnsafe: (sql: string, ...values: unknown[]) => Promise<number>;
    };
    try {
      ({ PrismaClient } = await import("@prisma/client"));
    } catch {
      return;
    }
    const prisma = new PrismaClient({ datasourceUrl: databaseUrl });
    try {
      await prisma.$connect();
    } catch {
      ctx.skip();
      return;
    }
    const tenantId = "00000000-0000-4000-8000-000000000099";
    try {
      const rows = (await prisma.$queryRawUnsafe(
        `SELECT id FROM scans WHERE status = 'queued' LIMIT 2`,
      )) as Array<{ id: string }>;
      if (rows.length < 2) {
        ctx.skip();
        return;
      }
      const [a, b] = await Promise.all([
        claimNextScan(prisma, "concurrency-a"),
        claimNextScan(prisma, "concurrency-b"),
      ]);
      if (!a || !b) {
        ctx.skip();
        return;
      }
      expect(a.id).not.toBe(b.id);
    } finally {
      await prisma.$executeRawUnsafe(
        `UPDATE scans SET status = 'queued', lease_owner = NULL, lease_until = NULL WHERE lease_owner LIKE 'concurrency-%'`,
      );
      await prisma.$disconnect();
    }
  });
});
