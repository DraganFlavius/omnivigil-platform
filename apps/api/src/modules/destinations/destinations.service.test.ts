import { describe, expect, it } from "vitest";
import { createDestinationSchema } from "@omnivigil/core";
import { DestinationsService } from "./destinations.service";
import { DestinationsController } from "./destinations.controller";
import { PERMISSION_KEY } from "../../common/require-permission.decorator";
import { ROLES_KEY } from "../../common/roles.decorator";
import { PermissionsGuard } from "../../common/permissions.guard";
import type { AuthenticatedPrincipal } from "@omnivigil/core";

const tenantId = "11111111-1111-4111-8111-111111111111";
const userId = "22222222-2222-4222-8222-222222222222";
const pepper = "p".repeat(32);
const owner: AuthenticatedPrincipal = {
  userId,
  tenantId,
  email: "owner@example.com",
  name: "Owner",
  role: "owner",
  authMethod: "jwt",
};
const analyst: AuthenticatedPrincipal = { ...owner, role: "analyst", email: "a@example.com" };

function reflector(permission: string | undefined) {
  return { getAllAndOverride: () => permission } as never;
}

function context(user: AuthenticatedPrincipal) {
  return {
    getHandler: () => ({}),
    getClass: () => ({}),
    switchToHttp: () => ({ getRequest: () => ({ user }) }),
  } as never;
}

describe("DestinationsService", () => {
  it("hashes the secret at create and omits it from GET", async () => {
    const secret = "whsec_owner_shared_secret";
    let stored: { secretHash: string; url: string; keyPrefix: string } | undefined;
    const prisma = {
      withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
        fn({
          tenantDestination: {
            findFirst: async () => null,
            findMany: async () => [
              {
                id: "33333333-3333-4333-8333-333333333333",
                tenantId,
                type: "webhook",
                url: stored?.url,
                secretHash: stored?.secretHash,
                keyPrefix: stored?.keyPrefix,
                events: ["scan.completed", "finding.regressed"],
                createdBy: userId,
                createdAt: new Date("2026-09-17T00:00:00.000Z"),
                disabledAt: null,
              },
            ],
            create: async ({ data }: { data: { secretHash: string; url: string; keyPrefix: string } }) => {
              stored = data;
              return {
                id: "33333333-3333-4333-8333-333333333333",
                tenantId,
                type: "webhook",
                ...data,
                events: ["scan.completed", "finding.regressed"],
                createdBy: userId,
                createdAt: new Date("2026-09-17T00:00:00.000Z"),
                disabledAt: null,
              };
            },
          },
          auditEvent: { create: async () => ({}) },
        } as never),
    };
    const service = new DestinationsService(prisma as never, {
      get: () => pepper,
    } as never);
    const created = await service.create(owner, {
      type: "webhook",
      url: "https://hooks.example.com/ov",
      secret,
    });
    expect(created.secret).toBe(secret);
    expect(stored?.secretHash).not.toBe(secret);
    expect(stored?.secretHash.startsWith("enc:v1:")).toBe(true);
    const listed = await service.list(owner);
    expect(listed).toHaveLength(1);
    expect(listed[0]).not.toHaveProperty("secret");
    expect(listed[0]).not.toHaveProperty("secretHash");
    expect(JSON.stringify(listed)).not.toContain(secret);
    expect(listed[0]?.keyPrefix).toBe(secret.slice(0, 12));
  });

  it("rejects loopback and link-local webhook URLs", () => {
    expect(createDestinationSchema.safeParse({ type: "webhook", url: "http://127.0.0.1", secret: "whsec_owner_shared_secret" }).success).toBe(false);
    expect(createDestinationSchema.safeParse({ type: "webhook", url: "http://169.254.169.254", secret: "whsec_owner_shared_secret" }).success).toBe(false);
    expect(createDestinationSchema.safeParse({ type: "email_disabled" }).success).toBe(false);
    expect(createDestinationSchema.safeParse({ type: "email_disabled" }).error?.issues[0]?.message).toBe(
      "email_disabled until Prompt 15+",
    );
  });
});

describe("DestinationsController RBAC", () => {
  it("POST destinations is owner|admin webhook:manage; analysts cannot", () => {
    expect(Reflect.getMetadata(PERMISSION_KEY, DestinationsController.prototype.create)).toBe("webhook:manage");
    expect(Reflect.getMetadata(ROLES_KEY, DestinationsController.prototype.create)).toEqual(["owner", "admin"]);
    const guard = new PermissionsGuard(reflector("webhook:manage"));
    expect(() => guard.canActivate(context(analyst))).toThrow();
    expect(guard.canActivate(context(owner))).toBe(true);
  });
});
