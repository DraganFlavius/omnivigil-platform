import { describe, expect, it } from "vitest";
import { createWatchSchema } from "@omnivigil/core";
import { verifyDestinationSignature, signDestinationBody } from "@omnivigil/orchestrator";
import { WatchesController } from "./watches.controller";
import { WatchesService } from "./watches.service";
import { PERMISSION_KEY } from "../../common/require-permission.decorator";
import { ROLES_KEY } from "../../common/roles.decorator";
import { PermissionsGuard } from "../../common/permissions.guard";
import type { AuthenticatedPrincipal } from "@omnivigil/core";
import { nextWatchRunAt } from "./watch-schedule";

const tenantId = "11111111-1111-4111-8111-111111111111";
const userId = "22222222-2222-4222-8222-222222222222";
const projectId = "33333333-3333-4333-8333-333333333333";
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

describe("WatchesService", () => {
  it("sets nextRunAt in the future and rejects a second active watch", async () => {
    const created: Array<Record<string, unknown>> = [];
    const prisma = {
      withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
        fn({
          project: { findFirst: async () => ({ id: projectId }) },
          asset: { findFirst: async () => null },
          watch: {
            findFirst: async () => (created.length ? created[0] : null),
            findMany: async () => created,
            create: async ({ data }: { data: Record<string, unknown> }) => {
              const row = {
                id: "44444444-4444-4444-8444-444444444444",
                tenantId,
                lastScanId: null,
                lastStatus: null,
                createdBy: userId,
                createdAt: new Date(),
                disabledAt: null,
                ...data,
              };
              created.push(row);
              return row;
            },
          },
          auditEvent: { create: async () => ({}) },
        } as never),
    };
    const service = new WatchesService(prisma as never);
    const before = Date.now();
    const watch = await service.create(owner, { projectId, cadence: "hourly" });
    expect(watch.nextRunAt.getTime()).toBeGreaterThan(before);
    expect(watch.nextRunAt.getTime()).toBeGreaterThanOrEqual(before + 3_600_000 - 50);
    await expect(service.create(owner, { projectId, cadence: "daily" })).rejects.toMatchObject({
      code: "conflict",
    });
  });
});

describe("WatchesController RBAC", () => {
  it("blocks analysts from POST /v1/watches", () => {
    expect(Reflect.getMetadata(PERMISSION_KEY, WatchesController.prototype.create)).toBe("scan:create");
    expect(Reflect.getMetadata(ROLES_KEY, WatchesController.prototype.create)).toEqual(["owner", "admin"]);
    expect(Reflect.getMetadata(PERMISSION_KEY, WatchesController.prototype.list)).toBe("project:read");
    const guard = new PermissionsGuard(reflector("scan:create"));
    expect(() => guard.canActivate(context(analyst))).toThrow();
    expect(guard.canActivate(context(owner))).toBe(true);
  });
});

describe("watch input", () => {
  it("rejects rpcUrl and unknown fields", () => {
    expect(
      createWatchSchema.safeParse({
        projectId,
        cadence: "hourly",
        rpcUrl: "http://127.0.0.1:8545",
      }).success,
    ).toBe(false);
    expect(nextWatchRunAt(new Date("2026-09-17T00:00:00.000Z"), "weekly").toISOString()).toBe(
      "2026-09-24T00:00:00.000Z",
    );
  });
});

describe("Prompt 14 HMAC still holds", () => {
  it("signs and verifies destination bodies", () => {
    const secret = "whsec_owner_shared_secret";
    const raw = JSON.stringify({ event: "scan.completed" });
    const sig = signDestinationBody(secret, raw);
    expect(verifyDestinationSignature(secret, raw, sig)).toBe(true);
    expect(verifyDestinationSignature("wrong-secret-value!", raw, sig)).toBe(false);
  });
});
