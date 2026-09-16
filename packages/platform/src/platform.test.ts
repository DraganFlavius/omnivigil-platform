import { describe, expect, it } from "vitest";
import { AnalysisCache } from "./cache.js";
import { PriorityQueue, scanPriority } from "./queue.js";
import { WorkerPool } from "./workers.js";
import { RateLimiter } from "./rate-limit.js";
import { generateSbomFromLockfile } from "./sbom.js";

describe("analysis cache", () => {
  it("returns cached AST work and records hits", () => {
    const cache = new AnalysisCache(10, 60_000);
    let calls = 0;
    const a = cache.wrap("ast", ["src.ts", "const x = 1"], () => {
      calls += 1;
      return { ok: true };
    });
    const b = cache.wrap("ast", ["src.ts", "const x = 1"], () => {
      calls += 1;
      return { ok: false };
    });
    expect(a).toEqual({ ok: true });
    expect(b).toEqual({ ok: true });
    expect(calls).toBe(1);
    expect(cache.stats().hits).toBe(1);
  });
});

describe("priority queue and workers", () => {
  it("dequeues high-criticality jobs first", () => {
    const q = new PriorityQueue<string>();
    q.enqueue({ id: "low", priority: scanPriority(2, 1), payload: "routine" });
    q.enqueue({ id: "hot", priority: scanPriority(10, 10), payload: "critical" });
    expect(q.dequeue()?.payload).toBe("critical");
    expect(q.dequeue()?.payload).toBe("routine");
  });

  it("runs the pool with pre-emption at schedule time", async () => {
    const order: string[] = [];
    const pool = new WorkerPool(1);
    await pool.runAll([
      {
        id: "a",
        priority: 1,
        run: async () => {
          order.push("a");
          return 1;
        },
      },
      {
        id: "b",
        priority: 50,
        run: async () => {
          order.push("b");
          return 2;
        },
      },
    ]);
    expect(order[0]).toBe("b");
  });
});

describe("rate limiter", () => {
  it("throttles a tenant after the budget is exhausted", () => {
    const limiter = new RateLimiter({
      tenantPerMinute: 2,
      userPerMinute: 100,
      ipPerMinute: 100,
      scanCreatePerMinute: 100,
    });
    const first = limiter.check({ tenantId: "t1", userId: "u1", ip: "1.1.1.1", routeClass: "default" });
    const second = limiter.check({ tenantId: "t1", userId: "u1", ip: "1.1.1.1", routeClass: "default" });
    const third = limiter.check({ tenantId: "t1", userId: "u1", ip: "1.1.1.1", routeClass: "default" });
    expect(first.allowed).toBe(true);
    expect(second.allowed).toBe(true);
    expect(third.allowed).toBe(false);
  });
});

describe("sbom", () => {
  it("emits CycloneDX 1.6 and SPDX 2.3 from a lockfile fragment", () => {
    const lock = `lockfileVersion: '9.0'\n\npackages:\n\n  'zod@3.24.4':\n    resolution: {integrity: sha512-x}\n`;
    const sbom = generateSbomFromLockfile(lock);
    expect(sbom.cyclonedx.bomFormat).toBe("CycloneDX");
    expect(sbom.cyclonedx.specVersion).toBe("1.6");
    expect(sbom.spdx.spdxVersion).toBe("SPDX-2.3");
    expect(sbom.components.some((c) => c.name === "zod")).toBe(true);
  });
});
