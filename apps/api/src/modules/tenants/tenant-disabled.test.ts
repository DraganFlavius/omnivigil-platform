import { describe, expect, it, vi } from "vitest";
import { AppError } from "@omnivigil/core";
import * as crypto from "../../common/crypto";
import { AuthService } from "../auth/auth.service";
import { assertTenantActive } from "./tenant-active";
import { TenantsService } from "./tenants.service";
import { WatchSchedulerService } from "../watches/watch-scheduler.service";
import { CLAIM_DUE_WATCHES_SQL, type ClaimedWatch } from "../watches/watch-schedule";

const tenantId = "11111111-1111-4111-8111-111111111111";
const userId = "22222222-2222-4222-8222-222222222222";
const projectId = "33333333-3333-4333-8333-333333333333";

const owner = {
  userId,
  tenantId,
  email: "owner@example.com",
  name: "Owner",
  role: "owner" as const,
  authMethod: "jwt" as const,
};

describe("assertTenantActive", () => {
  it("throws tenant_disabled when status is suspended outside grace", () => {
    try {
      assertTenantActive({
        status: "suspended",
        deletedAt: null,
        suspendedAt: new Date(Date.now() - 8 * 24 * 60 * 60 * 1000),
      });
      throw new Error("expected tenant_disabled");
    } catch (error) {
      expect(error).toBeInstanceOf(AppError);
      expect((error as AppError).code).toBe("tenant_disabled");
      expect((error as AppError).httpStatus).toBe(403);
      expect((error as AppError).message).toBe("tenant_disabled");
    }
  });

  it("allows active tenants", () => {
    expect(() => assertTenantActive({ status: "active", deletedAt: null })).not.toThrow();
  });
});

describe("disabled tenant login", () => {
  it("password login → 403 tenant_disabled", async () => {
    vi.spyOn(crypto, "verifyPassword").mockResolvedValue(true);
    const auth = new AuthService(
      {
        withIdentityLookup: async (fn: (tx: never) => Promise<unknown>) =>
          fn({
            user: {
              findFirst: async () => ({
                id: userId,
                tenantId,
                email: "owner@example.com",
                name: "Owner",
                role: "owner",
                passwordHash: "hash",
                deletedAt: null,
              }),
            },
          } as never),
        tenant: {
          findFirst: async () => ({
            id: tenantId,
            status: "suspended",
            deletedAt: null,
            suspendedAt: new Date(Date.now() - 8 * 24 * 60 * 60 * 1000),
            name: "T",
            slug: "t",
          }),
        },
        withTenant: async () => {
          throw new Error("should not audit login for disabled tenant");
        },
      } as never,
      { signAsync: async () => "tok" } as never,
      { get: () => 28_800 } as never,
    );
    try {
      await auth.login({ email: "owner@example.com", password: "Omnivigil1!!!!" });
      throw new Error("expected tenant_disabled");
    } catch (error) {
      expect(error).toBeInstanceOf(AppError);
      expect((error as AppError).code).toBe("tenant_disabled");
      expect((error as AppError).httpStatus).toBe(403);
    } finally {
      vi.restoreAllMocks();
    }
  });

  it("valid JWT after disable → authenticate → tenant_disabled", async () => {
    const auth = new AuthService(
      {
        withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
          fn({
            user: {
              findFirst: async () => ({
                id: userId,
                tenantId,
                email: "owner@example.com",
                name: "Owner",
                role: "owner",
                deletedAt: null,
              }),
            },
            tenantMembership: {
              findUnique: async () => ({
                userId,
                tenantId,
                role: "owner",
              }),
            },
            sessionRevocation: {
              findUnique: async () => null,
            },
          } as never),
        tenant: {
          findFirst: async () => ({
            id: tenantId,
            status: "suspended",
            deletedAt: null,
            suspendedAt: new Date(Date.now() - 8 * 24 * 60 * 60 * 1000),
            name: "T",
            slug: "t",
          }),
        },
      } as never,
      {
        verifyAsync: async () => ({
          sub: userId,
          tid: tenantId,
          tenant_id: tenantId,
          jti: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
          role: "owner",
          email: "owner@example.com",
          name: "Owner",
        }),
      } as never,
      {
        get: (key: string) =>
          ({
            OMNIVIGIL_JWT_ISSUER: "omnivigil",
            OMNIVIGIL_JWT_AUDIENCE: "omnivigil-api",
            OMNIVIGIL_API_KEY_PEPPER: "p".repeat(32),
          })[key],
      } as never,
    );
    try {
      await auth.authenticate("header.payload.sig");
      throw new Error("expected tenant_disabled");
    } catch (error) {
      expect(error).toBeInstanceOf(AppError);
      expect((error as AppError).code).toBe("tenant_disabled");
      expect((error as AppError).httpStatus).toBe(403);
    }
  });
});

describe("TenantsService.updateStatus", () => {
  it("owner can suspend and audits tenant.status_changed", async () => {
    const audits: unknown[] = [];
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
          createdAt: new Date(),
          updatedAt: new Date(),
          createdBy: userId,
          updatedBy: userId,
        }),
        update: async ({ data }: { data: { status: string } }) => ({
          id: tenantId,
          status: data.status,
          deletedAt: null,
          name: "T",
          slug: "t",
          retentionDays: 90,
          ssoConfig: null,
          pilotEndsAt: null,
          suspendedAt: data.status === "suspended" ? new Date() : null,
          createdAt: new Date(),
          updatedAt: new Date(),
          createdBy: userId,
          updatedBy: userId,
        }),
      },
      withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
        fn({
          auditEvent: {
            create: async ({ data }: { data: unknown }) => {
              audits.push(data);
              return data;
            },
          },
        } as never),
    } as never);

    const tenant = await service.updateStatus(owner, tenantId, { status: "suspended" });
    expect(tenant.status).toBe("suspended");
    expect(audits).toHaveLength(1);
    expect(audits[0]).toMatchObject({
      action: "tenant.status_changed",
      metadata: { from: "active", to: "suspended" },
    });
  });

  it("non-owner cannot change status", async () => {
    const service = new TenantsService({} as never);
    try {
      await service.updateStatus({ ...owner, role: "admin" }, tenantId, { status: "suspended" });
      throw new Error("expected forbidden");
    } catch (error) {
      expect(error).toBeInstanceOf(AppError);
      expect((error as AppError).code).toBe("forbidden");
    }
  });
});

describe("watch tick skips disabled tenants", () => {
  it("claim SQL joins tenants and requires status active", () => {
    expect(CLAIM_DUE_WATCHES_SQL).toMatch(/INNER JOIN public\.tenants/);
    expect(CLAIM_DUE_WATCHES_SQL).toMatch(/t\.status = 'active'/);
  });

  it("processClaimed does not insert a scan for suspended tenants", async () => {
    let scanCreated = false;
    let lastStatus: string | undefined;
    const watch: ClaimedWatch = {
      id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      tenantId,
      projectId,
      assetId: null,
      cadence: "hourly",
      createdBy: userId,
      nextRunAt: new Date(),
    };
    const scheduler = new WatchSchedulerService({
      withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
        fn({
          tenant: {
            findFirst: async () => ({ status: "suspended" }),
          },
          watch: {
            update: async ({ data }: { data: { lastStatus?: string } }) => {
              lastStatus = data.lastStatus;
              return {};
            },
          },
          scan: {
            findFirst: async () => null,
            count: async () => 0,
            create: async () => {
              scanCreated = true;
              return { id: "scan" };
            },
          },
          project: { findFirst: async () => ({ id: projectId }) },
          asset: { findFirst: async () => null },
          auditEvent: { create: async () => ({}) },
        } as never),
    } as never);

    await scheduler.processClaimed(watch);
    expect(scanCreated).toBe(false);
    expect(lastStatus).toBe("skipped_tenant_disabled");
  });
});
