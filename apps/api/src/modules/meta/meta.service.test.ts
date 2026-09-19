import { describe, expect, it } from "vitest";
import type { AuthenticatedPrincipal } from "@omnivigil/core";
import { PERMISSION_KEY } from "../../common/require-permission.decorator";
import { MetaController } from "./meta.controller";
import { isWorkerAlive, MetaService, WORKER_STALE_MS } from "./meta.service";

describe("MetaService worker alive", () => {
  it("alive=false when heartbeat is missing or older than 60s", () => {
    const now = Date.parse("2026-09-19T00:00:00.000Z");
    expect(isWorkerAlive(null, now)).toBe(false);
    expect(isWorkerAlive(new Date(now - WORKER_STALE_MS - 1), now)).toBe(false);
    expect(isWorkerAlive(new Date(now - WORKER_STALE_MS), now)).toBe(true);
    expect(isWorkerAlive(new Date(now - 10_000), now)).toBe(true);
  });
});

describe("MetaController RBAC", () => {
  it("GET /v1/meta/worker is available to any member who can read scans", () => {
    expect(Reflect.getMetadata(PERMISSION_KEY, MetaController.prototype.worker)).toBe("scan:read");
  });

  it("GET /v1/meta/quota is available to any member who can read scans", () => {
    expect(Reflect.getMetadata(PERMISSION_KEY, MetaController.prototype.quota)).toBe("scan:read");
  });

  it("GET /v1/meta/flags is authenticated (asset:read)", () => {
    expect(Reflect.getMetadata(PERMISSION_KEY, MetaController.prototype.flags)).toBe("asset:read");
  });
});

describe("MetaService.quota", () => {
  const owner: AuthenticatedPrincipal = {
    userId: "22222222-2222-4222-8222-222222222222",
    tenantId: "11111111-1111-4111-8111-111111111111",
    email: "owner@example.com",
    name: "Owner",
    role: "owner",
    authMethod: "jwt",
  };

  it("returns null max for a non-pilot", async () => {
    const meta = new MetaService(
      {
        tenant: { findFirst: async () => ({ pilotEndsAt: null }) },
        withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
          fn({
            scan: { count: async () => 3 },
            asset: { count: async () => 2 },
          } as never),
      } as never,
      { get: () => false } as never,
    );
    await expect(meta.quota(owner)).resolves.toEqual({
      scans: { used: 3, max: null, window: "24h" },
      assets: { used: 2, max: null },
    });
  });

  it("returns pilot caps when pilotEndsAt is set", async () => {
    const meta = new MetaService(
      {
        tenant: { findFirst: async () => ({ pilotEndsAt: new Date() }) },
        withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
          fn({
            scan: { count: async () => 20 },
            asset: { count: async () => 10 },
          } as never),
      } as never,
      { get: () => false } as never,
    );
    await expect(meta.quota(owner)).resolves.toEqual({
      scans: { used: 20, max: 20, window: "24h" },
      assets: { used: 10, max: 10 },
    });
  });
});
