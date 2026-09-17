import { describe, expect, it } from "vitest";
import { hasAnyRole, hasPermission, rolesForPermission } from "./rbac.js";

describe("RBAC", () => {
  it("grants owners every permission including tenant deletion", () => {
    expect(hasPermission("owner", "tenant:delete")).toBe(true);
    expect(hasPermission("owner", "scan:create")).toBe(true);
  });

  it("prevents admins from deleting the tenant", () => {
    expect(hasPermission("admin", "tenant:delete")).toBe(false);
    expect(hasPermission("admin", "project:create")).toBe(true);
  });

  it("allows analysts to triage findings but not create scans or projects", () => {
    expect(hasPermission("analyst", "finding:update")).toBe(true);
    expect(hasPermission("analyst", "audit:read")).toBe(false);
    expect(hasPermission("owner", "audit:read")).toBe(true);
    expect(hasPermission("admin", "audit:read")).toBe(true);
    expect(hasAnyRole("analyst", ["owner", "admin"])).toBe(false);
    expect(hasPermission("analyst", "scan:read")).toBe(true);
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

  it("lets analysts create reports but not change SSO, webhooks, or API keys", () => {
    expect(hasPermission("analyst", "report:create")).toBe(true);
    expect(hasPermission("analyst", "compliance:export")).toBe(true);
    expect(hasPermission("analyst", "webhook:manage")).toBe(false);
    expect(hasPermission("analyst", "apikey:create")).toBe(false);
    expect(hasPermission("analyst", "apikey:revoke")).toBe(false);
    expect(hasPermission("analyst", "finding:ingest")).toBe(false);
    expect(hasPermission("admin", "apikey:create")).toBe(true);
    expect(hasPermission("admin", "finding:ingest")).toBe(true);
    expect(hasPermission("admin", "webhook:manage")).toBe(true);
    expect(hasPermission("admin", "settings:update")).toBe(true);
    expect(hasPermission("admin", "compliance:export")).toBe(true);
    expect(hasPermission("viewer", "compliance:export")).toBe(false);
  });

  it("treats owner and admin as the scan-initiation roles", () => {
    expect(hasAnyRole("owner", ["owner", "admin"])).toBe(true);
    expect(hasAnyRole("admin", ["owner", "admin"])).toBe(true);
    expect(hasAnyRole("analyst", ["owner", "admin"])).toBe(false);
    expect(hasAnyRole("viewer", ["owner", "admin"])).toBe(false);
    expect(rolesForPermission("scan:create")).toEqual(["owner", "admin"]);
    expect(rolesForPermission("finding:read")).toEqual(["owner", "admin", "analyst", "viewer"]);
    expect(rolesForPermission("finding:update")).toEqual(["owner", "admin", "analyst"]);
    expect(rolesForPermission("apikey:create")).toEqual(["owner", "admin"]);
    expect(rolesForPermission("finding:ingest")).toEqual(["owner", "admin"]);
    expect(rolesForPermission("webhook:manage")).toEqual(["owner", "admin"]);
  });
});
