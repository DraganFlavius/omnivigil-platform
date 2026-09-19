import { describe, expect, it } from "vitest";
import { AppError } from "@omnivigil/core";
import { ScansService } from "./scans.service";
import { assertAssetOwnershipForScan } from "./scan-ownership";

const tenantId = "11111111-1111-4111-8111-111111111111";
const userId = "22222222-2222-4222-8222-222222222222";
const projectId = "33333333-3333-4333-8333-333333333333";
const assetId = "44444444-4444-4444-8444-444444444444";

const principal = {
  userId,
  tenantId,
  email: "owner@example.com",
  name: "Owner",
  role: "owner" as const,
  authMethod: "jwt" as const,
};

function prismaWithAsset(asset: Record<string, unknown>) {
  return {
    withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
      fn({
        project: {
          findFirst: async () => ({ id: projectId, tenantId, deletedAt: null }),
        },
        tenant: {
          findFirst: async () => ({ id: tenantId, pilotEndsAt: null, deletedAt: null }),
        },
        asset: {
          findFirst: async () => asset,
          update: async () => asset,
        },
        scan: {
          count: async () => 0,
          create: async () => {
            throw new Error("scan must not be created for unverified assets");
          },
        },
        auditEvent: { create: async () => ({}) },
      } as never),
  };
}

describe("assertAssetOwnershipForScan", () => {
  it("unverified + flag off → forbidden", () => {
    expect(() => assertAssetOwnershipForScan({ ownershipStatus: "unverified" }, false)).toThrow(AppError);
    try {
      assertAssetOwnershipForScan({ ownershipStatus: "unverified" }, false);
    } catch (error) {
      expect(error).toBeInstanceOf(AppError);
      expect((error as AppError).code).toBe("forbidden");
      expect((error as AppError).httpStatus).toBe(403);
    }
  });

  it("verified is allowed even when the demo flag is off", () => {
    expect(() => assertAssetOwnershipForScan({ ownershipStatus: "verified" }, false)).not.toThrow();
  });
});

describe("ScansService.create ownership gate", () => {
  it("unverified asset + flag off → POST scan 403", async () => {
    const service = new ScansService(prismaWithAsset({
      id: assetId,
      projectId,
      tenantId,
      type: "web_app",
      deletedAt: null,
      ownershipStatus: "unverified",
      config: { baseUrl: "https://app.example.com", environment: "production" },
    }) as never, { get: () => false } as never);
    try {
      await service.create(principal, { projectId, assetId, engine: "orchestrated" });
      throw new Error("expected forbidden");
    } catch (error) {
      expect(error).toBeInstanceOf(AppError);
      expect((error as AppError).code).toBe("forbidden");
      expect((error as AppError).httpStatus).toBe(403);
      expect((error as AppError).message).toMatch(/ownership is not verified/);
    }
  });
});

describe("ScansService.create empty sources", () => {
  it("verified web_app with no sources → 422 scan_no_sources before enqueue", async () => {
    const service = new ScansService(
      prismaWithAsset({
        id: assetId,
        projectId,
        tenantId,
        type: "web_app",
        deletedAt: null,
        ownershipStatus: "verified",
        config: { baseUrl: "https://app.example.com", environment: "production" },
      }) as never,
      { get: () => false } as never,
    );
    try {
      await service.create(principal, { projectId, assetId, engine: "traditional" });
      throw new Error("expected unprocessable");
    } catch (error) {
      expect(error).toBeInstanceOf(AppError);
      expect((error as AppError).code).toBe("unprocessable");
      expect((error as AppError).httpStatus).toBe(422);
      expect((error as AppError).details).toMatchObject({ scanErrorCode: "scan_no_sources" });
    }
  });
});
