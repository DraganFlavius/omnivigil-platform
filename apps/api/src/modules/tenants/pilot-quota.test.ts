import { describe, expect, it } from "vitest";
import { AppError } from "@omnivigil/core";
import { AssetsService } from "../assets/assets.service";
import { ScansService } from "../scans/scans.service";
import {
  assertPilotAssetQuota,
  assertPilotScanQuota,
  enforcePilotAssetQuota,
  enforcePilotScanQuota,
  isPilotTenant,
  PILOT_ASSET_MAX,
  PILOT_SCAN_MAX,
  quotaSnapshot,
} from "./pilot-quota";

const tenantId = "11111111-1111-4111-8111-111111111111";
const userId = "22222222-2222-4222-8222-222222222222";
const projectId = "33333333-3333-4333-8333-333333333333";
const assetId = "44444444-4444-4444-8444-444444444444";
const owner = {
  userId,
  tenantId,
  email: "owner@example.com",
  name: "Owner",
  role: "owner" as const,
  authMethod: "jwt" as const,
};

function quotaError(fn: () => unknown) {
  try {
    fn();
    throw new Error("expected AppError");
  } catch (error) {
    expect(error).toBeInstanceOf(AppError);
    return error as AppError;
  }
}

describe("pilot quota helpers", () => {
  it("treats non-null pilotEndsAt as a pilot", () => {
    expect(isPilotTenant({ pilotEndsAt: null })).toBe(false);
    expect(isPilotTenant(null)).toBe(false);
    expect(isPilotTenant({ pilotEndsAt: new Date("2026-10-03T00:00:00.000Z") })).toBe(true);
  });

  it("429 when a pilot exceeds 20 scans in 24h", () => {
    expect(() => assertPilotScanQuota(true, PILOT_SCAN_MAX - 1)).not.toThrow();
    const error = quotaError(() => assertPilotScanQuota(true, PILOT_SCAN_MAX));
    expect(error.code).toBe("scan_quota");
    expect(error.message).toBe("scan_quota");
    expect(error.httpStatus).toBe(429);
  });

  it("409 when a pilot exceeds 10 assets", () => {
    expect(() => assertPilotAssetQuota(true, PILOT_ASSET_MAX - 1)).not.toThrow();
    const error = quotaError(() => assertPilotAssetQuota(true, PILOT_ASSET_MAX));
    expect(error.code).toBe("asset_quota");
    expect(error.message).toBe("asset_quota");
    expect(error.httpStatus).toBe(409);
  });

  it("does not quota-gate a non-pilot tenant", () => {
    expect(() => assertPilotScanQuota(false, 10_000)).not.toThrow();
    expect(() => assertPilotAssetQuota(false, 10_000)).not.toThrow();
    expect(quotaSnapshot({ isPilot: false, scansUsed: 4, assetsUsed: 9 })).toEqual({
      scans: { used: 4, max: null, window: "24h" },
      assets: { used: 9, max: null },
    });
  });
});

describe("enforcePilot* with mocked counts", () => {
  it("429 when mocked scan count is 20 for a pilot", async () => {
    const tx = {
      tenant: { findFirst: async () => ({ pilotEndsAt: new Date() }) },
      scan: { count: async () => 20 },
    };
    await expect(enforcePilotScanQuota(tx, tenantId)).rejects.toMatchObject({
      code: "scan_quota",
      message: "scan_quota",
    });
  });

  it("409 when mocked asset count is 10 for a pilot", async () => {
    const tx = {
      tenant: { findFirst: async () => ({ pilotEndsAt: new Date() }) },
      asset: { count: async () => 10 },
    };
    await expect(enforcePilotAssetQuota(tx, tenantId)).rejects.toMatchObject({
      code: "asset_quota",
      message: "asset_quota",
    });
  });

  it("skips counts for a non-pilot", async () => {
    let scanned = false;
    const tx = {
      tenant: { findFirst: async () => ({ pilotEndsAt: null }) },
      scan: {
        count: async () => {
          scanned = true;
          return 99;
        },
      },
    };
    await enforcePilotScanQuota(tx, tenantId);
    expect(scanned).toBe(false);
  });
});

describe("ScansService.create pilot quota", () => {
  it("429 when a pilot already used 20 scans in 24h", async () => {
    const service = new ScansService(
      {
        withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
          fn({
            tenant: { findFirst: async () => ({ pilotEndsAt: new Date() }) },
            scan: { count: async () => 20, create: async () => {
              throw new Error("scan must not be created");
            } },
            project: { findFirst: async () => ({ id: projectId, tenantId, deletedAt: null }) },
            asset: { findFirst: async () => ({
              id: assetId,
              projectId,
              tenantId,
              type: "web_app",
              deletedAt: null,
              ownershipStatus: "verified",
            }) },
            auditEvent: { create: async () => ({}) },
          } as never),
      } as never,
      { get: () => false } as never,
    );
    try {
      await service.create(owner, { projectId, assetId, engine: "orchestrated" });
      throw new Error("expected scan_quota");
    } catch (error) {
      expect(error).toBeInstanceOf(AppError);
      expect((error as AppError).code).toBe("scan_quota");
      expect((error as AppError).message).toBe("scan_quota");
      expect((error as AppError).httpStatus).toBe(429);
    }
  });

  it("enqueues when the tenant is not a pilot even with high scan counts", async () => {
    const created = {
      id: "55555555-5555-4555-8555-555555555555",
      tenantId,
      projectId,
      assetId,
      engine: "orchestrated" as const,
      status: "queued" as const,
      trigger: "api" as const,
      profile: "standard" as const,
      priorityWeight: 5,
      progress: 0,
      heartbeatAt: null,
      errorCode: null,
      errorMessage: null,
      leaseOwner: null,
      leaseUntil: null,
      attempts: 0,
      startedAt: null,
      completedAt: null,
      createdAt: new Date(),
      updatedAt: new Date(),
      createdBy: userId,
      updatedBy: userId,
    };
    const service = new ScansService(
      {
        withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
          fn({
            tenant: { findFirst: async () => ({ pilotEndsAt: null }) },
            scan: { count: async () => 99, create: async () => created },
            project: { findFirst: async () => ({ id: projectId, tenantId, deletedAt: null }) },
            asset: {
              findFirst: async () => ({
                id: assetId,
                projectId,
                tenantId,
                type: "web_app",
                deletedAt: null,
                ownershipStatus: "verified",
                config: {
                  sources: { "apps/security-dashboard/page.tsx": "export default function Page(){}" },
                },
              }),
            },
            auditEvent: { create: async () => ({}) },
          } as never),
      } as never,
      { get: () => false } as never,
    );
    const scan = await service.create(owner, { projectId, assetId, engine: "orchestrated" });
    expect(scan.id).toBe(created.id);
    expect(scan.status).toBe("queued");
  });
});

describe("AssetsService.create pilot quota", () => {
  it("409 when a pilot already has 10 assets", async () => {
    const service = new AssetsService(
      {
        withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
          fn({
            tenant: { findFirst: async () => ({ pilotEndsAt: new Date() }) },
            asset: { count: async () => 10, create: async () => {
              throw new Error("asset must not be created");
            } },
            project: { findFirst: async () => ({ id: projectId, tenantId, deletedAt: null }) },
          } as never),
      } as never,
      { get: () => false } as never,
    );
    try {
      await service.create(owner, projectId, {
        name: "App",
        type: "web_app",
        config: { baseUrl: "https://app.example.com", environment: "production" },
      });
      throw new Error("expected asset_quota");
    } catch (error) {
      expect(error).toBeInstanceOf(AppError);
      expect((error as AppError).code).toBe("asset_quota");
      expect((error as AppError).message).toBe("asset_quota");
      expect((error as AppError).httpStatus).toBe(409);
    }
  });
});
