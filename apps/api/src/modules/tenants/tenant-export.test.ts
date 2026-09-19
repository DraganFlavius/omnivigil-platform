import { describe, expect, it } from "vitest";
import { AppError } from "@omnivigil/core";
import {
  assertTenantAccessible,
  assertTenantCanScan,
  isWithinExportGrace,
} from "./tenant-active";
import {
  assertExportPayloadSize,
  exportFindingRow,
  sanitizeAssetConfigForExport,
  TENANT_EXPORT_MAX_BYTES,
} from "./tenant-export";
import { TenantExportService } from "./tenant-export.service";
import { TenantsService } from "./tenants.service";

const tenantId = "11111111-1111-4111-8111-111111111111";
const userId = "22222222-2222-4222-8222-222222222222";
const fingerprint = "abcdef0123456789abcdef0123456789";

const owner = {
  userId,
  tenantId,
  email: "owner@example.com",
  name: "Owner",
  role: "owner" as const,
  authMethod: "jwt" as const,
};

describe("tenant export grace", () => {
  it("allows suspended tenants within 7 days and blocks scans", () => {
    const suspendedAt = new Date();
    const tenant = { status: "suspended" as const, deletedAt: null, suspendedAt };
    expect(() => assertTenantAccessible(tenant)).not.toThrow();
    expect(isWithinExportGrace(tenant)).toBe(true);
    try {
      assertTenantCanScan(tenant);
      throw new Error("expected tenant_disabled");
    } catch (error) {
      expect((error as AppError).code).toBe("tenant_disabled");
    }
  });

  it("blocks access after the 7-day grace", () => {
    const suspendedAt = new Date(Date.now() - 8 * 24 * 60 * 60 * 1000);
    try {
      assertTenantAccessible({ status: "suspended", deletedAt: null, suspendedAt });
      throw new Error("expected tenant_disabled");
    } catch (error) {
      expect((error as AppError).code).toBe("tenant_disabled");
    }
  });
});

describe("tenant export sanitization", () => {
  it("omits rpc secrets and source contents from assets", () => {
    const config = sanitizeAssetConfigForExport({
      baseUrl: "https://app.example.com",
      rpcUrl: "https://secret.rpc",
      apiKey: "sk-live",
      sources: { "a.ts": "const secret = 'AKIAIOSFODNN7EXAMPLE'" },
    });
    expect(config.baseUrl).toBe("https://app.example.com");
    expect(config.rpcUrl).toBeUndefined();
    expect(config.apiKey).toBeUndefined();
    expect(config.sources).toBeUndefined();
    expect(config.sourcePaths).toEqual(["a.ts"]);
    expect(JSON.stringify(config)).not.toContain("AKIA");
  });

  it("finding export keeps fingerprint and omits evidence snippets", () => {
    const row = exportFindingRow({
      id: "f1",
      fingerprint,
      detectorId: "secrets-hardcoded",
      detectorVersion: "1",
      status: "open",
      severity: "high",
      title: "secret",
      location: { kind: "source", filePath: "a.ts", startLine: 1, endLine: 1 },
    });
    expect(row.fingerprint).toBe(fingerprint);
    expect(row.detectorId).toBe("secrets-hardcoded");
    expect(row).not.toHaveProperty("evidence");
    expect(JSON.stringify(row)).not.toMatch(/AKIA|snippet|password=/i);
  });

  it("throws payload_too_large over 10MB", () => {
    const huge = { blob: "x".repeat(TENANT_EXPORT_MAX_BYTES + 10) };
    try {
      assertExportPayloadSize(huge);
      throw new Error("expected payload_too_large");
    } catch (error) {
      expect((error as AppError).code).toBe("payload_too_large");
      expect((error as AppError).httpStatus).toBe(413);
    }
  });
});

describe("TenantExportService", () => {
  it("owner export 200 contains tenantId and finding fingerprints", async () => {
    const now = new Date();
    const service = new TenantExportService({
      tenant: {
        findFirst: async () => ({
          id: tenantId,
          name: "T",
          slug: "t",
          status: "active",
          retentionDays: 90,
          ssoConfig: null,
          pilotEndsAt: null,
          suspendedAt: null,
          createdAt: now,
          updatedAt: now,
          createdBy: userId,
          updatedBy: userId,
          deletedAt: null,
        }),
      },
      withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
        fn({
          project: {
            findMany: async () => [
              {
                id: "33333333-3333-4333-8333-333333333333",
                name: "P",
                description: null,
                status: "active",
                createdAt: now,
              },
            ],
          },
          asset: {
            findMany: async () => [
              {
                id: "44444444-4444-4444-8444-444444444444",
                projectId: "33333333-3333-4333-8333-333333333333",
                name: "A",
                type: "web_app",
                chainId: null,
                address: null,
                ownershipStatus: "verified",
                config: {
                  sources: { "x.ts": "const secret='AKIAIOSFODNN7EXAMPLE'" },
                  rpcUrl: "https://rpc",
                },
              },
            ],
          },
          finding: {
            findMany: async () => [
              {
                id: "55555555-5555-4555-8555-555555555555",
                fingerprint,
                detectorId: "secrets-hardcoded",
                detectorVersion: "1",
                status: "open",
                severity: "high",
                title: "hardcoded secret",
                location: { kind: "source", filePath: "x.ts", startLine: 1, endLine: 1 },
              },
            ],
          },
          auditEvent: {
            findMany: async () => [
              {
                id: "66666666-6666-4666-8666-666666666666",
                tenantId,
                actorUserId: userId,
                action: "auth.login.password",
                entityType: "user",
                entityId: userId,
                metadata: { snippet: "AKIAIOSFODNN7EXAMPLE" },
                createdAt: now,
              },
            ],
          },
        } as never),
    } as never);

    const payload = await service.export(owner);
    expect(payload.tenant.id).toBe(tenantId);
    expect(payload.findings[0]?.fingerprint).toBe(fingerprint);
    expect(JSON.stringify(payload.assets)).not.toContain("AKIA");
    expect(JSON.stringify(payload.findings)).not.toContain("AKIA");
    expect(payload.audit.pages[0]?.sha256).toMatch(/^[a-f0-9]{64}$/);
  });

  it("analyst 403", async () => {
    const service = new TenantExportService({} as never);
    try {
      await service.export({ ...owner, role: "analyst" });
      throw new Error("expected forbidden");
    } catch (error) {
      expect((error as AppError).code).toBe("forbidden");
    }
  });

  it("suspended owner can still export within grace", async () => {
    const now = new Date();
    const service = new TenantExportService({
      tenant: {
        findFirst: async () => ({
          id: tenantId,
          name: "T",
          slug: "t",
          status: "suspended",
          retentionDays: 90,
          ssoConfig: null,
          pilotEndsAt: null,
          suspendedAt: now,
          createdAt: now,
          updatedAt: now,
          createdBy: userId,
          updatedBy: userId,
          deletedAt: null,
        }),
      },
      withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
        fn({
          project: { findMany: async () => [] },
          asset: { findMany: async () => [] },
          finding: { findMany: async () => [] },
          auditEvent: { findMany: async () => [] },
        } as never),
    } as never);
    const payload = await service.export(owner);
    expect(payload.tenant.status).toBe("suspended");
    expect(payload.exportExpiresAt).toBeTruthy();
  });
});

describe("updateStatus exportHint", () => {
  it("includes exportHint when suspending", async () => {
    const now = new Date();
    const service = new TenantsService({
      tenant: {
        findFirst: async () => ({
          id: tenantId,
          status: "active",
          deletedAt: null,
          name: "T",
          slug: "t",
          retentionDays: 90,
          ssoConfig: null,
          pilotEndsAt: null,
          suspendedAt: null,
          createdAt: now,
          updatedAt: now,
          createdBy: userId,
          updatedBy: userId,
        }),
        update: async ({ data }: { data: { status: string; suspendedAt: Date | null } }) => ({
          id: tenantId,
          status: data.status,
          deletedAt: null,
          name: "T",
          slug: "t",
          retentionDays: 90,
          ssoConfig: null,
          pilotEndsAt: null,
          suspendedAt: data.suspendedAt,
          createdAt: now,
          updatedAt: now,
          createdBy: userId,
          updatedBy: userId,
        }),
      },
      withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
        fn({ auditEvent: { create: async () => ({}) } } as never),
    } as never);
    const result = await service.updateStatus(owner, tenantId, { status: "suspended" });
    expect(result.status).toBe("suspended");
    expect(result.exportHint?.path).toBe("/v1/tenant/export");
    expect(result.exportHint?.availableForDays).toBe(7);
  });
});
