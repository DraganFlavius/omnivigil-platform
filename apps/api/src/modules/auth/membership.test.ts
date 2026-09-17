import { describe, expect, it } from "vitest";
import { switchTenantSchema } from "@omnivigil/core";
import { roleForTenant } from "./membership";

describe("tenant memberships", () => {
  const memberships = [
    { tenantId: "11111111-1111-4111-8111-111111111111", role: "owner" as const },
    { tenantId: "22222222-2222-4222-8222-222222222222", role: "viewer" as const },
  ];

  it("returns the role in the active tenant", () => {
    expect(roleForTenant(memberships, "22222222-2222-4222-8222-222222222222")).toBe("viewer");
  });

  it("does not invent a membership", () => {
    expect(roleForTenant(memberships, "33333333-3333-4333-8333-333333333333")).toBeUndefined();
  });

  it("requires a UUID tenantId to switch", () => {
    expect(switchTenantSchema.safeParse({ tenantId: "not-a-uuid" }).success).toBe(false);
    expect(
      switchTenantSchema.safeParse({ tenantId: "22222222-2222-4222-8222-222222222222" }).success,
    ).toBe(true);
  });
});
