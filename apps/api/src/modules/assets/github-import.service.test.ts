import { beforeEach, describe, expect, it, vi } from "vitest";
import { AppError } from "@omnivigil/core";

const { cloneAllowlistedRepo, collectDashboardSources, removeCloneTree } = vi.hoisted(() => ({
  cloneAllowlistedRepo: vi.fn(),
  collectDashboardSources: vi.fn(),
  removeCloneTree: vi.fn(),
}));

vi.mock("./github-import", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./github-import")>();
  return {
    ...actual,
    cloneAllowlistedRepo,
    collectDashboardSources,
    removeCloneTree,
  };
});

import { GithubImportService } from "./github-import.service";

const tenantId = "11111111-1111-4111-8111-111111111111";
const userId = "22222222-2222-4222-8222-222222222222";
const projectId = "33333333-3333-4333-8333-333333333333";
const assetId = "44444444-4444-4444-8444-444444444444";
const ALLOW = "github.com/Neuromesh-Security/neuromesh";

const principal = {
  userId,
  tenantId,
  email: "owner@example.com",
  name: "Owner",
  role: "owner" as const,
  authMethod: "jwt" as const,
};

describe("GithubImportService ownership", () => {
  beforeEach(() => {
    cloneAllowlistedRepo.mockReset();
    collectDashboardSources.mockReset();
    removeCloneTree.mockReset();
  });

  it("allowlisted import sets verified + github_admin", async () => {
    cloneAllowlistedRepo.mockResolvedValue("/tmp/ov-fake-clone");
    collectDashboardSources.mockReturnValue([
      { path: "apps/security-dashboard/src/app.tsx", content: "export const App = () => null;" },
    ]);
    let updated: Record<string, unknown> | undefined;
    const prisma = {
      withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
        fn({
          asset: {
            findFirst: async () => ({
              id: assetId,
              projectId,
              tenantId,
              type: "web_app",
              deletedAt: null,
              ownershipStatus: "unverified",
              config: { baseUrl: "https://app.example.com", environment: "production" },
            }),
            update: async ({ data }: { data: Record<string, unknown> }) => {
              updated = data;
              return { id: assetId, ...data };
            },
          },
          tenant: { findFirst: async () => ({ id: tenantId, pilotEndsAt: null, deletedAt: null }) },
          scan: { count: async () => 0 },
        } as never),
    };
    const scans = {
      enqueue: async () => ({ id: "55555555-5555-4555-8555-555555555555", status: "queued" }),
    };
    const service = new GithubImportService(prisma as never, scans as never, {
      get: () => ALLOW,
    } as never);
    const result = await service.importDashboard(principal, projectId, assetId, { ref: "main" });
    expect(result.fileCount).toBe(1);
    expect(updated?.ownershipStatus).toBe("verified");
    expect(updated?.ownershipMethod).toBe("github_admin");
    expect(updated?.ownershipVerifiedAt).toBeInstanceOf(Date);
    expect(updated?.ownershipRepo).toBe("github.com/Neuromesh-Security/neuromesh");
    expect(cloneAllowlistedRepo).toHaveBeenCalled();
  });

  it("still rejects a non-web_app", async () => {
    const prisma = {
      withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
        fn({
          asset: {
            findFirst: async () => ({
              id: assetId,
              type: "contract",
              deletedAt: null,
              config: { chainId: 1, address: "0x0000000000000000000000000000000000000001" },
            }),
          },
          tenant: { findFirst: async () => ({ id: tenantId, pilotEndsAt: null, deletedAt: null }) },
          scan: { count: async () => 0 },
        } as never),
    };
    const service = new GithubImportService(prisma as never, { enqueue: async () => ({}) } as never, {
      get: () => ALLOW,
    } as never);
    await expect(service.importDashboard(principal, projectId, assetId, {})).rejects.toBeInstanceOf(AppError);
    expect(cloneAllowlistedRepo).not.toHaveBeenCalled();
  });

  it("429 scan_quota before clone when the pilot is over the 24h scan cap", async () => {
    const prisma = {
      withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
        fn({
          asset: {
            findFirst: async () => ({
              id: assetId,
              type: "web_app",
              deletedAt: null,
              config: { baseUrl: "https://app.example.com", environment: "production" },
            }),
          },
          tenant: { findFirst: async () => ({ id: tenantId, pilotEndsAt: new Date(), deletedAt: null }) },
          scan: { count: async () => 20 },
        } as never),
    };
    const service = new GithubImportService(prisma as never, { enqueue: async () => ({}) } as never, {
      get: () => ALLOW,
    } as never);
    try {
      await service.importDashboard(principal, projectId, assetId, {});
      throw new Error("expected scan_quota");
    } catch (error) {
      expect(error).toBeInstanceOf(AppError);
      expect((error as AppError).code).toBe("scan_quota");
      expect((error as AppError).httpStatus).toBe(429);
    }
    expect(cloneAllowlistedRepo).not.toHaveBeenCalled();
  });
});
