import { describe, expect, it } from "vitest";
import { ROLES_KEY } from "./roles.decorator";
import { RolesGuard } from "./roles.guard";
import type { AuthenticatedPrincipal } from "@omnivigil/core";

function reflector(roles: string[] | undefined) {
  return {
    getAllAndOverride: () => roles,
  } as never;
}

function context(user?: AuthenticatedPrincipal) {
  return {
    getHandler: () => ({}),
    getClass: () => ({}),
    switchToHttp: () => ({
      getRequest: () => ({ user }),
    }),
  } as never;
}

const viewer: AuthenticatedPrincipal = {
  userId: "11111111-1111-4111-8111-111111111111",
  tenantId: "22222222-2222-4222-8222-222222222222",
  email: "v@example.com",
  name: "Viewer",
  role: "viewer",
  authMethod: "jwt",
};

describe("RolesGuard", () => {
  it("no-ops when a route does not declare @Roles", () => {
    const guard = new RolesGuard(reflector(undefined));
    expect(guard.canActivate(context(viewer))).toBe(true);
  });

  it("blocks analysts from owner/admin-only routes", () => {
    const guard = new RolesGuard(reflector(["owner", "admin"]));
    expect(() => guard.canActivate(context(viewer))).toThrow();
    expect(() =>
      guard.canActivate(context({ ...viewer, role: "analyst", email: "a@example.com" })),
    ).toThrow();
    expect(
      guard.canActivate(
        context({ ...viewer, role: "admin" }),
      ),
    ).toBe(true);
  });
});

describe("ROLES_KEY", () => {
  it("is a stable metadata key", () => {
    expect(ROLES_KEY).toBe("omnivigil:roles");
  });
});
