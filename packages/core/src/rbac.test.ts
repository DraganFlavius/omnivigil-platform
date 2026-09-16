import { describe, expect, it } from "vitest";
import { hasPermission } from "./rbac.js";

describe("RBAC", () => {
  it("grants owners every permission including tenant deletion", () => {
    expect(hasPermission("owner", "tenant:delete")).toBe(true);
    expect(hasPermission("owner", "scan:create")).toBe(true);
  });

  it("prevents admins from deleting the tenant", () => {
    expect(hasPermission("admin", "tenant:delete")).toBe(false);
    expect(hasPermission("admin", "project:create")).toBe(true);
  });

  it("allows analysts to create scans but not projects", () => {
    expect(hasPermission("analyst", "scan:create")).toBe(true);
    expect(hasPermission("analyst", "project:create")).toBe(false);
  });

  it("keeps viewers read-only including reports", () => {
    expect(hasPermission("viewer", "finding:read")).toBe(true);
    expect(hasPermission("viewer", "report:read")).toBe(true);
    expect(hasPermission("viewer", "finding:update")).toBe(false);
    expect(hasPermission("viewer", "scan:create")).toBe(false);
    expect(hasPermission("viewer", "apikey:create")).toBe(false);
    expect(hasPermission("viewer", "audit:read")).toBe(false);
    expect(hasPermission("viewer", "settings:update")).toBe(false);
  });

  it("lets analysts create reports but not change SSO or webhooks", () => {
    expect(hasPermission("analyst", "report:create")).toBe(true);
    expect(hasPermission("analyst", "compliance:export")).toBe(true);
    expect(hasPermission("analyst", "webhook:manage")).toBe(false);
    expect(hasPermission("admin", "webhook:manage")).toBe(true);
    expect(hasPermission("admin", "settings:update")).toBe(true);
    expect(hasPermission("admin", "compliance:export")).toBe(true);
    expect(hasPermission("viewer", "compliance:export")).toBe(false);
  });
});
