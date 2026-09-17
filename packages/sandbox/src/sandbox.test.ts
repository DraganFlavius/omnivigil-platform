import { describe, expect, it } from "vitest";
import { AppError } from "@omnivigil/core";
import { isAllowedAnalyzer } from "./allowlist.js";
import { assertAnalyzerCommand, assertSafeArg, engineChildEnv, isolatedEnv } from "./policy.js";
import { runSandboxed } from "./executor.js";

describe("sandbox allowlist", () => {
  it("permits analyzer basenames and rejects shells", () => {
    expect(isAllowedAnalyzer("solc")).toBe(true);
    expect(isAllowedAnalyzer("slither")).toBe(true);
    expect(isAllowedAnalyzer("/usr/local/bin/semgrep")).toBe(true);
    expect(isAllowedAnalyzer("bash")).toBe(false);
    expect(isAllowedAnalyzer("sh")).toBe(false);
    expect(isAllowedAnalyzer("cmd.exe")).toBe(false);
    expect(isAllowedAnalyzer("curl")).toBe(false);
    expect(isAllowedAnalyzer("wget")).toBe(false);
    expect(isAllowedAnalyzer("powershell")).toBe(false);
    expect(() => assertAnalyzerCommand("python")).toThrow(AppError);
    expect(() => assertAnalyzerCommand("curl")).toThrow(AppError);
    expect(() => assertSafeArg("foo; rm -rf /")).toThrow(AppError);
  });

  it("strips secrets from the isolated environment", () => {
    process.env.OMNIVIGIL_JWT_SECRET = "must-not-leak";
    process.env.DATABASE_URL = "postgresql://x";
    process.env.OMNIVIGIL_API_KEY_PEPPER = "pepper-must-not-leak-value";
    const env = isolatedEnv();
    expect(env.OMNIVIGIL_JWT_SECRET).toBeUndefined();
    expect(env.DATABASE_URL).toBeUndefined();
    expect(env.OMNIVIGIL_API_KEY_PEPPER).toBeUndefined();
    expect(env.PATH).toBeDefined();
  });

  it("engine child env allowlist excludes DATABASE_URL and JWT secret keys", () => {
    process.env.OMNIVIGIL_JWT_SECRET = "must-not-leak";
    process.env.DATABASE_URL = "postgresql://x";
    process.env.OMNIVIGIL_API_KEY_PEPPER = "pepper-must-not-leak-value";
    process.env.OMNIVIGIL_EVIDENCE_HMAC_KEY = "hmac-must-not-leak-value-32b";
    const env = engineChildEnv("/tmp/job");
    expect(env.DATABASE_URL).toBeUndefined();
    expect(env.OMNIVIGIL_JWT_SECRET).toBeUndefined();
    expect(env.OMNIVIGIL_API_KEY_PEPPER).toBeUndefined();
    expect(env.OMNIVIGIL_EVIDENCE_HMAC_KEY).toBeUndefined();
    expect(Object.keys(env).some((key) => /jwt|secret|pepper|database/i.test(key))).toBe(false);
  });

  it("returns not-installed for a missing allowlisted analyzer without throwing", async () => {
    const result = await runSandboxed("slither", ["--version"], { timeoutMs: 3_000 });
    expect(result.runtime).toBe("process");
    expect(result.available === false || result.code !== undefined).toBe(true);
  });
});
