import { describe, expect, it } from "vitest";
import { AppError } from "@omnivigil/core";
import { parseAccessTokenPayload } from "../../common/access-token";
import { AuthService } from "./auth.service";

const tenantId = "11111111-1111-4111-8111-111111111111";
const userId = "22222222-2222-4222-8222-222222222222";
const jtiA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const jtiB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const pepper = "p".repeat(32);

const userRow = {
  id: userId,
  tenantId,
  email: "owner@example.com",
  name: "Owner",
  role: "owner" as const,
  status: "active" as const,
  passwordHash: "scrypt:x:y",
  inviteTokenHash: null,
  inviteExpiresAt: null,
  createdAt: new Date(),
  updatedAt: new Date(),
  createdBy: null,
  updatedBy: null,
  deletedAt: null,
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
  createdAt: new Date(),
  updatedAt: new Date(),
  createdBy: userId,
  updatedBy: userId,
  deletedAt: null,
};

function makeAuth(opts: {
  revocations?: Set<string>;
  signJtis?: string[];
}) {
  const revocations = opts.revocations ?? new Set<string>();
  const signJtis = opts.signJtis ?? [jtiA, jtiB];
  let signIndex = 0;
  const audits: string[] = [];

  const prisma = {
    withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
      fn({
        user: {
          findFirst: async () => ({ ...userRow }),
        },
        tenantMembership: {
          findUnique: async () => ({
            id: "m1",
            userId,
            tenantId,
            role: "owner",
          }),
        },
        sessionRevocation: {
          findUnique: async ({ where }: { where: { jti: string } }) =>
            revocations.has(where.jti)
              ? {
                  jti: where.jti,
                  userId,
                  tenantId,
                  revokedAt: new Date(),
                  expiresAt: new Date(Date.now() + 86_400_000),
                }
              : null,
          upsert: async ({
            where,
            create,
          }: {
            where: { jti: string };
            create: { jti: string };
          }) => {
            revocations.add(where.jti ?? create.jti);
            return create;
          },
        },
        auditEvent: {
          create: async ({ data }: { data: { action: string } }) => {
            audits.push(data.action);
            return data;
          },
        },
      } as never),
    tenant: {
      findFirst: async () => tenantRow,
    },
    withIdentityLookup: async (fn: (tx: never) => Promise<unknown>) =>
      fn({
        user: { findFirst: async () => ({ ...userRow }) },
        tenantMembership: {
          findUnique: async () => ({
            id: "m1",
            userId,
            tenantId,
            role: "owner",
            tenant: tenantRow,
            user: userRow,
          }),
        },
      } as never),
  };

  const jwt = {
    signAsync: async (payload: Record<string, unknown>) => {
      const jti = signJtis[Math.min(signIndex, signJtis.length - 1)]!;
      signIndex += 1;
      return JSON.stringify({ ...payload, jti });
    },
    verifyAsync: async (token: string) => JSON.parse(token) as Record<string, unknown>,
  };

  const config = {
    get: (key: string) => {
      if (key === "OMNIVIGIL_API_KEY_PEPPER") return pepper;
      if (key === "OMNIVIGIL_SESSION_TTL_SEC") return 28_800;
      if (key === "OMNIVIGIL_JWT_ISSUER") return "omnivigil";
      if (key === "OMNIVIGIL_JWT_AUDIENCE") return "omnivigil-api";
      return undefined;
    },
  };

  const auth = new AuthService(prisma as never, jwt as never, config as never);
  return { auth, revocations, audits };
}

describe("session jti revoke", () => {
  it("login → logout → same Authorization → 401 session_revoked", async () => {
    const { auth, revocations } = makeAuth({ signJtis: [jtiA] });
    const issued = await auth.renewSession(
      {
        userId,
        tenantId,
        email: userRow.email,
        name: userRow.name,
        role: "owner",
        authMethod: "jwt",
      },
      undefined,
      undefined,
    );
    const claims = JSON.parse(issued.accessToken) as { jti: string };
    expect(claims.jti).toBe(jtiA);

    await auth.logout({
      userId,
      tenantId,
      email: userRow.email,
      name: userRow.name,
      role: "owner",
      authMethod: "jwt",
      jti: claims.jti,
    });
    expect(revocations.has(jtiA)).toBe(true);

    try {
      await auth.authenticate(issued.accessToken);
      throw new Error("expected session_revoked");
    } catch (error) {
      expect((error as AppError).code).toBe("session_revoked");
      expect((error as AppError).httpStatus).toBe(401);
    }
  });

  it("sliding renew: old jti rejected, new jti accepted", async () => {
    const { auth, revocations } = makeAuth({ signJtis: [jtiA, jtiB] });
    const first = await auth.renewSession(
      {
        userId,
        tenantId,
        email: userRow.email,
        name: userRow.name,
        role: "owner",
        authMethod: "jwt",
      },
      undefined,
      undefined,
    );
    const firstJti = (JSON.parse(first.accessToken) as { jti: string }).jti;

    const second = await auth.renewSession(
      {
        userId,
        tenantId,
        email: userRow.email,
        name: userRow.name,
        role: "owner",
        authMethod: "jwt",
        jti: firstJti,
      },
      firstJti,
      Math.floor(Date.now() / 1000) + 3600,
    );
    const secondJti = (JSON.parse(second.accessToken) as { jti: string }).jti;
    expect(secondJti).toBe(jtiB);
    expect(revocations.has(firstJti)).toBe(true);

    try {
      await auth.authenticate(first.accessToken);
      throw new Error("expected session_revoked");
    } catch (error) {
      expect((error as AppError).code).toBe("session_revoked");
    }

    const principal = await auth.authenticate(second.accessToken);
    expect(principal.jti).toBe(jtiB);
    expect(principal.userId).toBe(userId);
  });

  it("access tokens require jti", () => {
    expect(() =>
      parseAccessTokenPayload({
        sub: userId,
        tid: tenantId,
        role: "owner",
        email: "owner@example.com",
        name: "Owner",
      }),
    ).toThrow();
    expect(
      parseAccessTokenPayload({
        sub: userId,
        tid: tenantId,
        jti: jtiA,
        role: "owner",
        email: "owner@example.com",
        name: "Owner",
      }).jti,
    ).toBe(jtiA);
  });
});
