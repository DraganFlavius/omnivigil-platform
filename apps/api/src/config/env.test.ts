import { describe, expect, it } from "vitest";
import { hasPermission } from "@omnivigil/core";
import { envSchema } from "./env";

describe("environment validation", () => {
  it("rejects a short JWT secret", () => {
    const parsed = envSchema.safeParse({
      DATABASE_URL: "postgresql://omnivigil:omnivigil@localhost:5432/omnivigil",
      OMNIVIGIL_JWT_SECRET: "short",
      OMNIVIGIL_API_KEY_PEPPER: "also-short",
    });
    expect(parsed.success).toBe(false);
  });

  it("accepts a complete configuration including hardening defaults", () => {
    const parsed = envSchema.parse({
      DATABASE_URL: "postgresql://omnivigil:omnivigil@localhost:5432/omnivigil",
      OMNIVIGIL_JWT_SECRET: "x".repeat(32),
      OMNIVIGIL_API_KEY_PEPPER: "y".repeat(32),
    });
    expect(parsed.OMNIVIGIL_HTTP_PORT).toBe(8080);
    expect(parsed.OMNIVIGIL_SESSION_TTL_SEC).toBe(28_800);
    expect(parsed.OMNIVIGIL_SECRETS_PROVIDER).toBe("env");
    expect(parsed.OMNIVIGIL_SANDBOX_RUNTIME).toBe("process");
    expect(parsed.OMNIVIGIL_SCAN_DEFER).toBe(false);
    expect(parsed.OMNIVIGIL_WORKER_POLL_MS).toBe(2000);
    expect(parsed.OMNIVIGIL_GC_MS).toBe(60_000);
    expect(parsed.OMNIVIGIL_WATCH_TICK_MS).toBe(30_000);
    expect(parsed.OMNIVIGIL_REQUIRE_APP_ROLE).toBe("false");
    expect(parsed.OMNIVIGIL_OIDC_ISSUER).toBe("");
    expect(
      envSchema.parse({
        DATABASE_URL: "postgresql://omnivigil:omnivigil@localhost:5432/omnivigil",
        OMNIVIGIL_JWT_SECRET: "x".repeat(32),
        OMNIVIGIL_API_KEY_PEPPER: "y".repeat(32),
        OMNIVIGIL_WORKER_POLL_MS: "200",
      }).OMNIVIGIL_WORKER_POLL_MS,
    ).toBe(200);
    expect(parsed.OMNIVIGIL_AI_PROVIDER).toBe("mock");
    expect(parsed.OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS).toBe(false);
  });

  it("rejects session TTL above the 24h absolute cap", () => {
    const parsed = envSchema.safeParse({
      DATABASE_URL: "postgresql://omnivigil:omnivigil@localhost:5432/omnivigil",
      OMNIVIGIL_JWT_SECRET: "x".repeat(32),
      OMNIVIGIL_API_KEY_PEPPER: "y".repeat(32),
      OMNIVIGIL_SESSION_TTL_SEC: 86_401,
    });
    expect(parsed.success).toBe(false);
  });

  it("allows a short TTL for tests via OMNIVIGIL_SESSION_TTL_SEC=60", () => {
    const parsed = envSchema.parse({
      DATABASE_URL: "postgresql://omnivigil:omnivigil@localhost:5432/omnivigil",
      OMNIVIGIL_JWT_SECRET: "x".repeat(32),
      OMNIVIGIL_API_KEY_PEPPER: "y".repeat(32),
      OMNIVIGIL_SESSION_TTL_SEC: 60,
    });
    expect(parsed.OMNIVIGIL_SESSION_TTL_SEC).toBe(60);
  });
});

describe("permission matrix used by API guards", () => {
  it("restricts scan creation to owner and admin; viewers are read-only", () => {
    expect(hasPermission("viewer", "scan:create")).toBe(false);
    expect(hasPermission("analyst", "scan:create")).toBe(false);
    expect(hasPermission("admin", "scan:create")).toBe(true);
    expect(hasPermission("owner", "scan:create")).toBe(true);
    expect(hasPermission("admin", "settings:update")).toBe(true);
    expect(hasPermission("viewer", "finding:read")).toBe(true);
    expect(hasPermission("viewer", "report:read")).toBe(true);
    expect(hasPermission("viewer", "audit:read")).toBe(false);
    expect(hasPermission("analyst", "compliance:export")).toBe(true);
    expect(hasPermission("analyst", "apikey:create")).toBe(false);
    expect(hasPermission("analyst", "finding:ingest")).toBe(false);
    expect(hasPermission("viewer", "compliance:export")).toBe(false);
  });
});
