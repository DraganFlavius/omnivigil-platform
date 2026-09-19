import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  EXAMPLE_SECRETS,
  FORBIDDEN_PRODUCTION_DB_USERS,
  PRODUCTION_DB_ROLE,
  TOY_SECRET_SUBSTRINGS,
  assertProductionIdentity,
  isProductionToySecret,
} from "./production-guard";
import {
  EXAMPLE_SECRETS as RULE_EXAMPLE_SECRETS,
  FORBIDDEN_PRODUCTION_DB_USERS as RULE_FORBIDDEN,
  PRODUCTION_DB_ROLE as RULE_ROLE,
  TOY_SECRET_SUBSTRINGS as RULE_TOY,
  checkCookieSecure,
  checkDbRole,
  checkEngineChild,
  checkOidc,
  checkEmailSink,
  checkSecrets,
  checkSourceRepoAllowlist,
  checkUnverifiedAssets,
  evaluateProdChecks,
  isProductionToySecret as ruleIsToy,
  loadEnvFile,
  parseEnvFile,
} from "../../../../scripts/prod-check-rules.mjs";

const fixtures = join(__dirname, "..", "..", "..", "..", "scripts", "fixtures");
const goodEnvPath = join(fixtures, "prod-check.good.env");
const badEnvPath = join(fixtures, "prod-check.bad.env");
const LONG = "a7f3c91e2b8d4f6a0c5e9b1d3f7a2c6e8b0d4f6a8c1e3b5d7f9a2c4e6b8d0f12";
const APP_URL = "postgresql://omnivigil_app:s3cret@db.example:5432/omnivigil?schema=public";

function baseEnv(overrides: Record<string, string> = {}) {
  return {
    NODE_ENV: "production",
    DATABASE_URL: APP_URL,
    OMNIVIGIL_JWT_SECRET: LONG,
    OMNIVIGIL_API_KEY_PEPPER: LONG,
    OMNIVIGIL_EVIDENCE_HMAC_KEY: LONG,
    OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS: "false",
    ...overrides,
  };
}

describe("prod-check rules stay aligned with Prompt 18 production-guard", () => {
  it("shares db role, forbidden users, and toy/example secret lists", () => {
    expect(RULE_ROLE).toBe(PRODUCTION_DB_ROLE);
    expect(RULE_FORBIDDEN).toEqual(FORBIDDEN_PRODUCTION_DB_USERS);
    expect(RULE_TOY).toEqual([...TOY_SECRET_SUBSTRINGS]);
    expect([...RULE_EXAMPLE_SECRETS].sort()).toEqual([...EXAMPLE_SECRETS].sort());
  });

  it("toy-secret predicate matches the boot guard", () => {
    expect(ruleIsToy("replace-with-a-long-random-secret")).toBe(true);
    expect(isProductionToySecret("replace-with-a-long-random-secret")).toBe(true);
    expect(ruleIsToy(LONG)).toBe(false);
    expect(isProductionToySecret(LONG)).toBe(false);
  });

  it("Prompt 18 guard still throws on postgres", () => {
    expect(() =>
      assertProductionIdentity({
        nodeEnv: "production",
        databaseUrl: "postgresql://postgres:postgres@localhost:5432/omnivigil",
        jwtSecret: LONG,
        apiKeyPepper: LONG,
      }),
    ).toThrow(/production boot refused: db_role/);
  });
});

describe("checkDbRole", () => {
  it("passes omnivigil_app", () => {
    expect(checkDbRole(baseEnv()).status).toBe("PASS");
  });

  it("fails postgres and omnivigil owner", () => {
    expect(
      checkDbRole(baseEnv({ DATABASE_URL: "postgresql://postgres:x@localhost:5432/omnivigil" })).status,
    ).toBe("FAIL");
    expect(
      checkDbRole(
        baseEnv({ DATABASE_URL: "postgresql://omnivigil:omnivigil@localhost:5433/omnivigil?schema=public" }),
      ).status,
    ).toBe("FAIL");
  });
});

describe("checkSecrets", () => {
  it("passes JWT, pepper, and destination envelope ≥ 32 and not examples", () => {
    expect(checkSecrets(baseEnv()).status).toBe("PASS");
    expect(
      checkSecrets(
        baseEnv({
          DESTINATION_ENVELOPE_KEY: `${LONG}ff`,
        }),
      ).status,
    ).toBe("PASS");
  });

  it("fails short, example, and missing envelope values", () => {
    expect(checkSecrets(baseEnv({ OMNIVIGIL_JWT_SECRET: "too-short" })).status).toBe("FAIL");
    expect(
      checkSecrets(baseEnv({ OMNIVIGIL_JWT_SECRET: "replace-with-a-long-random-secret" })).status,
    ).toBe("FAIL");
    expect(
      checkSecrets(baseEnv({ OMNIVIGIL_API_KEY_PEPPER: "change-me-change-me-change-me-change" })).status,
    ).toBe("FAIL");
    const noEnvelope = baseEnv();
    delete noEnvelope.OMNIVIGIL_EVIDENCE_HMAC_KEY;
    expect(checkSecrets(noEnvelope).status).toBe("FAIL");
  });
});

describe("checkUnverifiedAssets", () => {
  it("passes when unset or false", () => {
    expect(checkUnverifiedAssets(baseEnv()).status).toBe("PASS");
    const unset = baseEnv();
    delete unset.OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS;
    expect(checkUnverifiedAssets(unset).status).toBe("PASS");
  });

  it("fails when true", () => {
    expect(checkUnverifiedAssets(baseEnv({ OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS: "true" })).status).toBe(
      "FAIL",
    );
  });
});

describe("checkOidc", () => {
  it("warns when issuer is unset", () => {
    expect(checkOidc(baseEnv()).status).toBe("WARN");
  });

  it("passes https redirect when issuer is set", () => {
    expect(
      checkOidc(
        baseEnv({
          OMNIVIGIL_OIDC_ISSUER: "https://idp.example.com",
          OMNIVIGIL_OIDC_REDIRECT_URI: "https://omnivigil.example.com/v1/auth/oidc/callback",
        }),
      ).status,
    ).toBe("PASS");
  });

  it("fails http redirect when issuer is set", () => {
    expect(
      checkOidc(
        baseEnv({
          OMNIVIGIL_OIDC_ISSUER: "https://idp.example.com",
          OMNIVIGIL_OIDC_REDIRECT_URI: "http://localhost:8080/v1/auth/oidc/callback",
        }),
      ).status,
    ).toBe("FAIL");
  });
});

describe("checkSourceRepoAllowlist", () => {
  it("passes when unset or github.com", () => {
    expect(checkSourceRepoAllowlist(baseEnv()).status).toBe("PASS");
    expect(
      checkSourceRepoAllowlist(baseEnv({ OMNIVIGIL_SOURCE_REPO_ALLOWLIST: "github.com/org/repo" })).status,
    ).toBe("PASS");
    expect(
      checkSourceRepoAllowlist(
        baseEnv({ OMNIVIGIL_SOURCE_REPO_ALLOWLIST: "https://github.com/org/repo.git" }),
      ).status,
    ).toBe("PASS");
  });

  it("fails raw IPs and non-github hosts", () => {
    expect(
      checkSourceRepoAllowlist(baseEnv({ OMNIVIGIL_SOURCE_REPO_ALLOWLIST: "140.82.112.3/org/repo" })).status,
    ).toBe("FAIL");
    expect(
      checkSourceRepoAllowlist(baseEnv({ OMNIVIGIL_SOURCE_REPO_ALLOWLIST: "https://1.2.3.4/org/repo" })).status,
    ).toBe("FAIL");
    expect(
      checkSourceRepoAllowlist(baseEnv({ OMNIVIGIL_SOURCE_REPO_ALLOWLIST: "gitlab.com/org/repo" })).status,
    ).toBe("FAIL");
  });
});

describe("checkCookieSecure", () => {
  it("passes only when NODE_ENV=production", () => {
    expect(checkCookieSecure(baseEnv()).status).toBe("PASS");
    expect(checkCookieSecure(baseEnv({ NODE_ENV: "test" })).status).toBe("FAIL");
    expect(checkCookieSecure(baseEnv({ NODE_ENV: "development" })).status).toBe("FAIL");
  });
});

describe("checkEngineChild", () => {
  it("passes when the child path exists", () => {
    expect(checkEngineChild({ engineChildExists: true }).status).toBe("PASS");
  });

  it("warns when missing in a dry run and fails when required", () => {
    expect(checkEngineChild({ engineChildExists: false, requireEngineChild: false }).status).toBe("WARN");
    expect(checkEngineChild({ engineChildExists: false, requireEngineChild: true }).status).toBe("FAIL");
  });
});

describe("checkEmailSink", () => {
  it("warns in production when email transport is unset", () => {
    expect(checkEmailSink(baseEnv()).status).toBe("WARN");
    expect(checkEmailSink(baseEnv({ OMNIVIGIL_MAIL_WEBHOOK: "https://mail.example/hook" })).status).toBe("PASS");
  });
});

describe("fixtures", () => {
  it("good dummy env passes every check (engine-child stubbed present)", () => {
    const env = loadEnvFile(goodEnvPath);
    const evaluation = evaluateProdChecks(env, { engineChildExists: true, requireEngineChild: true });
    expect(evaluation.ok).toBe(true);
    expect(evaluation.checks.map((c: { id: string; status: string }) => [c.id, c.status])).toEqual([
      ["db_role", "PASS"],
      ["secrets", "PASS"],
      ["unverified_assets", "PASS"],
      ["oidc", "PASS"],
      ["email_sink", "WARN"],
      ["source_repo_allowlist", "PASS"],
      ["cookie_secure", "PASS"],
      ["engine_child", "PASS"],
    ]);
  });

  it("bad dummy env fails closed on DATABASE_URL user=omnivigil", () => {
    const env = loadEnvFile(badEnvPath);
    expect(env.DATABASE_URL).toMatch(/postgresql:\/\/omnivigil:/);
    const evaluation = evaluateProdChecks(env, { engineChildExists: true, requireEngineChild: true });
    expect(evaluation.ok).toBe(false);
    expect(evaluation.checks.find((c: { id: string }) => c.id === "db_role")?.status).toBe("FAIL");
  });

  it("parses env files without leaking example placeholders as production-ok", () => {
    const parsed = parseEnvFile(readFileSync(goodEnvPath, "utf8"));
    expect(parsed.NODE_ENV).toBe("production");
    expect(ruleIsToy(parsed.OMNIVIGIL_JWT_SECRET)).toBe(false);
  });
});
