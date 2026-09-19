import { describe, expect, it } from "vitest";
import { AppError } from "@omnivigil/core";
import { hashApiKey } from "../../common/crypto";
import { MembersService } from "./members.service";

const tenantId = "11111111-1111-4111-8111-111111111111";
const otherTenantId = "33333333-3333-4333-8333-333333333333";
const ownerId = "22222222-2222-4222-8222-222222222222";
const analystId = "44444444-4444-4444-8444-444444444444";
const pepper = "test-pepper-must-be-at-least-32b";

const owner = {
  userId: ownerId,
  tenantId,
  email: "owner@example.com",
  name: "Owner",
  role: "owner" as const,
  authMethod: "jwt" as const,
};

function config() {
  return { get: () => pepper };
}

describe("MembersService.invite", () => {
  it("owner invites new email → 201 shape with inviteToken once; list shows invited", async () => {
    const created: Array<Record<string, unknown>> = [];
    const memberships: Array<Record<string, unknown>> = [];
    const audits: string[] = [];
    const now = new Date();

    const service = new MembersService(
      {
        withIdentityLookup: async (fn: (tx: never) => Promise<unknown>) =>
          fn({ user: { findFirst: async () => null } } as never),
        withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
          fn({
            user: {
              create: async ({ data }: { data: Record<string, unknown> }) => {
                const row = {
                  id: "55555555-5555-4555-8555-555555555555",
                  ...data,
                  createdAt: now,
                  updatedAt: now,
                  deletedAt: null,
                };
                created.push(row);
                return row;
              },
            },
            tenantMembership: {
              create: async ({ data }: { data: Record<string, unknown> }) => {
                memberships.push(data);
                return { id: "m1", ...data, createdAt: now };
              },
              findMany: async () =>
                memberships.map((m, i) => ({
                  id: `m${i}`,
                  userId: m.userId,
                  tenantId: m.tenantId,
                  role: m.role,
                  createdAt: now,
                  user: created.find((u) => u.id === m.userId) ?? {
                    id: m.userId,
                    email: "analyst@example.com",
                    status: "invited",
                    deletedAt: null,
                  },
                })),
            },
            auditEvent: {
              create: async ({ data }: { data: { action: string } }) => {
                audits.push(data.action);
                return data;
              },
            },
          } as never),
      } as never,
      config() as never,
    );

    const invited = await service.invite(owner, { email: "analyst@example.com", role: "analyst" });
    expect(invited.status).toBe("invited");
    expect(invited.inviteToken).toMatch(/^ovinv_/);
    expect(invited.inviteUrl).toBe("/invite/accept");
    expect(invited.email).toBe("analyst@example.com");
    expect(created[0]?.inviteTokenHash).toBe(hashApiKey(invited.inviteToken!, pepper));
    expect(memberships).toHaveLength(1);
    expect(audits).toContain("member.invited");

    const listed = await service.list(owner);
    expect(listed.some((m) => m.email === "analyst@example.com" && m.status === "invited")).toBe(true);
  });

  it("known email without membership → attach without token", async () => {
    const audits: Array<{ action: string; metadata: Record<string, unknown> }> = [];
    const service = new MembersService(
      {
        withIdentityLookup: async (fn: (tx: never) => Promise<unknown>) =>
          fn({
            user: {
              findFirst: async () => ({
                id: analystId,
                tenantId: otherTenantId,
                email: "taken@example.com",
                status: "active",
                deletedAt: null,
              }),
            },
          } as never),
        withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
          fn({
            tenantMembership: {
              findUnique: async () => null,
              create: async ({ data }: { data: Record<string, unknown> }) => ({
                id: "m-attach",
                ...data,
              }),
            },
            auditEvent: {
              create: async ({ data }: { data: { action: string; metadata: Record<string, unknown> } }) => {
                audits.push(data);
                return data;
              },
            },
          } as never),
      } as never,
      config() as never,
    );
    const result = await service.invite(owner, { email: "taken@example.com", role: "admin" });
    expect(result).toEqual({
      userId: analystId,
      email: "taken@example.com",
      role: "admin",
      invited: true,
      existingUser: true,
    });
    expect(result).not.toHaveProperty("inviteToken");
    expect(audits[0]?.action).toBe("member.invited");
    expect(audits[0]?.metadata.existingUser).toBe(true);
  });

  it("already a member → 409 already_member", async () => {
    const service = new MembersService(
      {
        withIdentityLookup: async (fn: (tx: never) => Promise<unknown>) =>
          fn({
            user: {
              findFirst: async () => ({
                id: analystId,
                tenantId,
                email: "here@example.com",
                status: "active",
                deletedAt: null,
              }),
            },
          } as never),
        withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
          fn({
            tenantMembership: {
              findUnique: async () => ({
                id: "m1",
                userId: analystId,
                tenantId,
                role: "viewer",
              }),
            },
          } as never),
      } as never,
      config() as never,
    );
    try {
      await service.invite(owner, { email: "here@example.com", role: "viewer" });
      throw new Error("expected already_member");
    } catch (error) {
      expect((error as AppError).code).toBe("already_member");
      expect((error as AppError).httpStatus).toBe(409);
    }
  });

  it("analyst cannot invite", async () => {
    const service = new MembersService({} as never, config() as never);
    try {
      await service.invite({ ...owner, role: "analyst" }, { email: "x@example.com", role: "viewer" });
      throw new Error("expected forbidden");
    } catch (error) {
      expect((error as AppError).code).toBe("forbidden");
    }
  });
});

describe("MembersService.remove", () => {
  it("last-owner delete → 409", async () => {
    const service = new MembersService(
      {
        withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
          fn({
            tenantMembership: {
              findUnique: async () => ({
                id: "m-owner",
                userId: ownerId,
                tenantId,
                role: "owner",
              }),
              count: async () => 1,
            },
          } as never),
      } as never,
      config() as never,
    );
    try {
      await service.remove(owner, ownerId);
      throw new Error("expected conflict");
    } catch (error) {
      expect((error as AppError).code).toBe("conflict");
      expect((error as AppError).httpStatus).toBe(409);
      expect((error as AppError).message).toMatch(/last owner/i);
    }
  });
});

describe("AuthService.acceptInvite (unit)", () => {
  it("accept token → active analyst principal", async () => {
    const { AuthService } = await import("../auth/auth.service");
    const raw = "ovinv_testtokenvalue";
    const tokenHash = hashApiKey(raw, pepper);
    const now = new Date();
    let updatedStatus: string | null = null;
    const userRow = {
      id: analystId,
      tenantId,
      email: "analyst@example.com",
      name: "Pending",
      role: "analyst" as const,
      status: "invited" as const,
      passwordHash: "scrypt:x:y",
      inviteTokenHash: tokenHash,
      inviteExpiresAt: new Date(Date.now() + 86_400_000),
      createdAt: now,
      updatedAt: now,
      createdBy: ownerId,
      updatedBy: ownerId,
      deletedAt: null,
      suspendedAt: null as Date | null,
    };
    const tenantRow = {
      id: tenantId,
      name: "T",
      slug: "t",
      status: "active" as const,
      retentionDays: 90,
      ssoConfig: null,
      pilotEndsAt: null,
      suspendedAt: null,
      createdAt: now,
      updatedAt: now,
      createdBy: ownerId,
      updatedBy: ownerId,
      deletedAt: null,
    };

    const auth = new AuthService(
      {
        withIdentityLookup: async (fn: (tx: never) => Promise<unknown>) =>
          fn({
            user: {
              findFirst: async ({ where }: { where: { inviteTokenHash?: string } }) =>
                where.inviteTokenHash === tokenHash ? { ...userRow } : null,
            },
          } as never),
        withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
          fn({
            user: {
              update: async ({ data }: { data: { status: string; name: string } }) => {
                updatedStatus = data.status;
                return { ...userRow, ...data, inviteTokenHash: null, inviteExpiresAt: null };
              },
            },
            tenantMembership: {
              findUnique: async () => ({
                id: "m1",
                userId: analystId,
                tenantId,
                role: "analyst",
              }),
            },
            auditEvent: { create: async () => ({}) },
          } as never),
        tenant: {
          findFirst: async () => tenantRow,
        },
      } as never,
      {
        signAsync: async () => "jwt.token.here",
        verifyAsync: async () => ({}),
      } as never,
      {
        get: (key: string) => {
          if (key === "OMNIVIGIL_API_KEY_PEPPER") return pepper;
          if (key === "OMNIVIGIL_SESSION_TTL_SEC") return 3600;
          if (key === "OMNIVIGIL_JWT_ISSUER") return "omnivigil";
          if (key === "OMNIVIGIL_JWT_AUDIENCE") return "omnivigil-api";
          return undefined;
        },
      } as never,
    );

    const result = await auth.acceptInvite({
      token: raw,
      name: "Analyst One",
      password: "password-long-enough",
    });
    expect(updatedStatus).toBe("active");
    expect(result.user.role).toBe("analyst");
    expect(result.user.email).toBe("analyst@example.com");
    expect(result.accessToken).toBeTruthy();
  });

  it("expired or unknown token → 401", async () => {
    const { AuthService } = await import("../auth/auth.service");
    const authMissing = new AuthService(
      {
        withIdentityLookup: async (fn: (tx: never) => Promise<unknown>) =>
          fn({ user: { findFirst: async () => null } } as never),
      } as never,
      { signAsync: async () => "", verifyAsync: async () => ({}) } as never,
      { get: () => pepper } as never,
    );
    try {
      await authMissing.acceptInvite({
        token: "ovinv_unknown_token_xx",
        name: "X",
        password: "password-long-enough",
      });
      throw new Error("expected unauthorized");
    } catch (error) {
      expect((error as AppError).code).toBe("unauthorized");
      expect((error as AppError).httpStatus).toBe(401);
    }

    const expiredHash = hashApiKey("ovinv_expiredtoken_xx", pepper);
    const authExpired = new AuthService(
      {
        withIdentityLookup: async (fn: (tx: never) => Promise<unknown>) =>
          fn({
            user: {
              findFirst: async () => ({
                id: analystId,
                tenantId,
                email: "e@example.com",
                status: "invited",
                inviteTokenHash: expiredHash,
                inviteExpiresAt: new Date(Date.now() - 1000),
                deletedAt: null,
              }),
            },
          } as never),
      } as never,
      { signAsync: async () => "", verifyAsync: async () => ({}) } as never,
      { get: () => pepper } as never,
    );
    try {
      await authExpired.acceptInvite({
        token: "ovinv_expiredtoken_xx",
        name: "X",
        password: "password-long-enough",
      });
      throw new Error("expected unauthorized");
    } catch (error) {
      expect((error as AppError).code).toBe("unauthorized");
      expect((error as AppError).httpStatus).toBe(401);
    }
  });
});
