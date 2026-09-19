import { describe, expect, it, vi } from "vitest";
import { AppError, type AuthenticatedPrincipal } from "@omnivigil/core";
import { assertProductionIdentity } from "../../config/production-guard";
import { PERMISSION_KEY } from "../../common/require-permission.decorator";
import { ROLES_KEY } from "../../common/roles.decorator";
import { ProjectsController } from "./projects.controller";
import { DEMO_PACK_SPECS, loadDemoPackSource } from "./demo-packs";
import { DemoScanService } from "./demo-scan.service";

const tenantId = "11111111-1111-4111-8111-111111111111";
const userId = "22222222-2222-4222-8222-222222222222";
const projectId = "33333333-3333-4333-8333-333333333333";
const assetId = "44444444-4444-4444-8444-444444444444";
const scanId = "55555555-5555-4555-8555-555555555555";

const principal: AuthenticatedPrincipal = {
  userId,
  tenantId,
  email: "owner@example.com",
  name: "Owner",
  role: "owner",
  authMethod: "jwt",
};

const appUrl = "postgresql://omnivigil_app:s3cret@db.example:5432/omnivigil?schema=public";
const randomSecret = () => "c".repeat(64);

describe("demo corpus fixtures", () => {
  it("solidity pack reads classic-cei.sol from frozen corpus", () => {
    const loaded = loadDemoPackSource("solidity-reentrancy");
    expect(loaded.fileName).toBe("classic-cei.sol");
    expect(loaded.content).toContain("ClassicCei");
    expect(DEMO_PACK_SPECS["solidity-reentrancy"].corpusRel).toContain("classic-cei.sol");
  });

  it("js pack reads xss-innerhtml.ts from frozen corpus", () => {
    const loaded = loadDemoPackSource("js-xss");
    expect(loaded.fileName).toBe("xss-innerhtml.ts");
    expect(loaded.content).toContain("innerHTML");
    expect(DEMO_PACK_SPECS["js-xss"].corpusRel).toContain("xss-innerhtml.ts");
  });
});

describe("DemoScanService", () => {
  it("flag off → 403 demo_disabled", async () => {
    const service = new DemoScanService(
      { withTenant: async () => {
        throw new Error("must not touch db when disabled");
      } } as never,
      { enqueue: async () => {
        throw new Error("must not enqueue");
      } } as never,
      { get: () => false } as never,
    );
    try {
      await service.run(principal, projectId, { pack: "solidity-reentrancy" });
      throw new Error("expected demo_disabled");
    } catch (error) {
      expect(error).toBeInstanceOf(AppError);
      expect((error as AppError).code).toBe("demo_disabled");
      expect((error as AppError).httpStatus).toBe(403);
    }
  });

  it("flag on + solidity pack → scan has classic-cei.sol sources", async () => {
    let savedConfig: Record<string, unknown> | null = null;
    const enqueue = vi.fn(async () => ({ id: scanId, status: "queued" }));
    const service = new DemoScanService(
      {
        withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
          fn({
            project: {
              findFirst: async () => ({ id: projectId, tenantId, deletedAt: null }),
            },
            tenant: {
              findFirst: async () => ({ id: tenantId, pilotEndsAt: null, deletedAt: null }),
            },
            asset: {
              findFirst: async () => null,
              count: async () => 0,
              create: async ({ data }: { data: { id?: string; config: Record<string, unknown> } }) => {
                savedConfig = data.config;
                return { id: assetId, ...data };
              },
            },
          } as never),
      } as never,
      { enqueue } as never,
      { get: (key: string) => (key === "OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS" ? true : undefined) } as never,
    );

    const result = await service.run(principal, projectId, { pack: "solidity-reentrancy" });
    expect(result).toEqual({ scanId, assetId });
    expect(savedConfig?.sources).toMatchObject({
      "classic-cei.sol": expect.stringContaining("ClassicCei"),
    });
    expect(enqueue).toHaveBeenCalledWith(
      expect.objectContaining({
        projectId,
        assetId,
        engine: "orchestrated",
        trigger: "manual",
      }),
    );
  });

  it("flag on + js pack → sources contain xss-innerhtml.ts", async () => {
    let savedConfig: Record<string, unknown> | null = null;
    const service = new DemoScanService(
      {
        withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
          fn({
            project: {
              findFirst: async () => ({ id: projectId, tenantId, deletedAt: null }),
            },
            tenant: {
              findFirst: async () => ({ id: tenantId, pilotEndsAt: null, deletedAt: null }),
            },
            asset: {
              findFirst: async () => null,
              count: async () => 0,
              create: async ({ data }: { data: { config: Record<string, unknown> } }) => {
                savedConfig = data.config;
                return { id: assetId, ...data };
              },
            },
          } as never),
      } as never,
      { enqueue: async () => ({ id: scanId, status: "queued" }) } as never,
      { get: () => true } as never,
    );

    await service.run(principal, projectId, { pack: "js-xss" });
    expect(savedConfig?.sources).toMatchObject({
      "xss-innerhtml.ts": expect.stringContaining("innerHTML"),
    });
  });
});

describe("ProjectsController demo-scan RBAC", () => {
  it("POST demo-scan requires scan:create and owner|admin", () => {
    expect(Reflect.getMetadata(PERMISSION_KEY, ProjectsController.prototype.demoScan)).toBe(
      "scan:create",
    );
    expect(Reflect.getMetadata(ROLES_KEY, ProjectsController.prototype.demoScan)).toEqual([
      "owner",
      "admin",
    ]);
  });
});

describe("production guard still rejects ALLOW_UNVERIFIED", () => {
  it("production + ALLOW_UNVERIFIED_ASSETS=true → throws unverified_assets", () => {
    try {
      assertProductionIdentity({
        nodeEnv: "production",
        databaseUrl: appUrl,
        jwtSecret: randomSecret(),
        apiKeyPepper: randomSecret(),
        allowUnverifiedAssets: true,
      });
      throw new Error("expected refuse");
    } catch (error) {
      expect(error).toBeInstanceOf(AppError);
      expect((error as AppError).message).toBe("production boot refused: unverified_assets");
    }
  });
});
