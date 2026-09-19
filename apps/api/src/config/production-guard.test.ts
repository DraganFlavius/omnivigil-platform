import { randomBytes } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import { AppError } from "@omnivigil/core";
import { engineChildEnv } from "@omnivigil/sandbox";
import {
  assertProductionIdentity,
  assertProductionRoleAttributes,
  FORBIDDEN_PRODUCTION_DB_USERS,
} from "./production-guard";

const appUrl = "postgresql://omnivigil_app:s3cret@db.example:5432/omnivigil?schema=public";
const ownerUrl = "postgresql://omnivigil:omnivigil@localhost:5433/omnivigil?schema=public";
const postgresUrl = "postgresql://postgres:postgres@localhost:5432/omnivigil";
const randomSecret = () => randomBytes(32).toString("hex");

function expectRefused(fn: () => unknown, check: "jwt" | "pepper" | "db_role" | "unverified_assets") {
  try {
    fn();
    throw new Error("expected production identity to refuse");
  } catch (error) {
    if (error instanceof Error && error.message === "expected production identity to refuse") throw error;
    expect(error).toBeInstanceOf(AppError);
    expect((error as AppError).code).toBe("forbidden");
    expect((error as AppError).message).toBe(`production boot refused: ${check}`);
    expect((error as AppError).details).toEqual({ check });
    expect(JSON.stringify((error as AppError).details)).not.toMatch(/change-me|s3cret|hex/i);
  }
}

describe("assertProductionIdentity", () => {
  it("production + user=postgres → throws db_role", () => {
    expectRefused(
      () =>
        assertProductionIdentity({
          nodeEnv: "production",
          databaseUrl: postgresUrl,
          jwtSecret: randomSecret(),
          apiKeyPepper: randomSecret(),
        }),
      "db_role",
    );
  });

  it("production + user=omnivigil → throws db_role", () => {
    expectRefused(
      () =>
        assertProductionIdentity({
          nodeEnv: "production",
          databaseUrl: ownerUrl,
          jwtSecret: randomSecret(),
          apiKeyPepper: randomSecret(),
        }),
      "db_role",
    );
  });

  it("production + user=omnivigil_app + 32-byte random secrets → ok (no DB)", () => {
    expect(
      assertProductionIdentity({
        nodeEnv: "production",
        databaseUrl: appUrl,
        jwtSecret: randomSecret(),
        apiKeyPepper: randomSecret(),
      }),
    ).toEqual({ ok: true });
  });

  it("NODE_ENV=test + user=omnivigil + short ci secrets → ok", () => {
    expect(
      assertProductionIdentity({
        nodeEnv: "test",
        databaseUrl: ownerUrl,
        jwtSecret: "ci-jwt-secret-must-be-at-least-32b",
        apiKeyPepper: "ci-pepper-secret-must-be-32bytes",
      }),
    ).toEqual({ ok: true });
  });

  it("production + omnivigil_app + jwt change-me → throws jwt", () => {
    expectRefused(
      () =>
        assertProductionIdentity({
          nodeEnv: "production",
          databaseUrl: appUrl,
          jwtSecret: "change-me-change-me-change-me-change",
          apiKeyPepper: randomSecret(),
        }),
      "jwt",
    );
  });

  it("OMNIVIGIL_REQUIRE_APP_ROLE=true rejects forbidden users even in development", () => {
    expect(FORBIDDEN_PRODUCTION_DB_USERS).toEqual(["postgres", "omnivigil", "root", "supabase_admin"]);
    expectRefused(
      () =>
        assertProductionIdentity({
          nodeEnv: "development",
          requireAppRole: "true",
          databaseUrl: "postgresql://ROOT:x@localhost:5432/omnivigil",
          jwtSecret: randomSecret(),
          apiKeyPepper: randomSecret(),
        }),
      "db_role",
    );
  });

  it("rejects .env.example jwt exactly", () => {
    expectRefused(
      () =>
        assertProductionIdentity({
          nodeEnv: "production",
          databaseUrl: appUrl,
          jwtSecret: "replace-with-a-long-random-secret",
          apiKeyPepper: randomSecret(),
        }),
      "jwt",
    );
  });

  it("production + ALLOW_UNVERIFIED_ASSETS=true → throws unverified_assets", () => {
    expectRefused(
      () =>
        assertProductionIdentity({
          nodeEnv: "production",
          databaseUrl: appUrl,
          jwtSecret: randomSecret(),
          apiKeyPepper: randomSecret(),
          allowUnverifiedAssets: true,
        }),
      "unverified_assets",
    );
    expectRefused(
      () =>
        assertProductionIdentity({
          nodeEnv: "production",
          databaseUrl: appUrl,
          jwtSecret: randomSecret(),
          apiKeyPepper: randomSecret(),
          allowUnverifiedAssets: "true",
        }),
      "unverified_assets",
    );
  });

  it("development + ALLOW_UNVERIFIED_ASSETS=true is allowed", () => {
    expect(
      assertProductionIdentity({
        nodeEnv: "development",
        databaseUrl: ownerUrl,
        jwtSecret: "ci-jwt-secret-must-be-at-least-32b",
        apiKeyPepper: "ci-pepper-secret-must-be-32bytes",
        allowUnverifiedAssets: true,
      }),
    ).toEqual({ ok: true });
  });

  it("rejects a superuser or BYPASSRLS role probe without Postgres", () => {
    expect(() =>
      assertProductionRoleAttributes({ user: "omnivigil_app", rolbypassrls: true, rolsuper: false }),
    ).toThrow(AppError);
    expect(() =>
      assertProductionRoleAttributes({ user: "omnivigil_app", rolbypassrls: false, rolsuper: true }),
    ).toThrow(AppError);
    expect(() =>
      assertProductionRoleAttributes({ user: "omnivigil_app", rolbypassrls: false, rolsuper: false }),
    ).not.toThrow();
  });
});

describe("Prompt 17 child env", () => {
  const previous = {
    DATABASE_URL: process.env.DATABASE_URL,
    OMNIVIGIL_JWT_SECRET: process.env.OMNIVIGIL_JWT_SECRET,
    OMNIVIGIL_API_KEY_PEPPER: process.env.OMNIVIGIL_API_KEY_PEPPER,
  };
  afterEach(() => {
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });

  it("still strips DATABASE_URL and JWT secret keys", () => {
    process.env.DATABASE_URL = appUrl;
    process.env.OMNIVIGIL_JWT_SECRET = randomSecret();
    process.env.OMNIVIGIL_API_KEY_PEPPER = randomSecret();
    const env = engineChildEnv("/tmp/ov-job");
    expect(env.DATABASE_URL).toBeUndefined();
    expect(env.OMNIVIGIL_JWT_SECRET).toBeUndefined();
    expect(env.OMNIVIGIL_API_KEY_PEPPER).toBeUndefined();
  });
});
