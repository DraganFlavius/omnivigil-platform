import { describe, expect, it } from "vitest";
import { AppError } from "@omnivigil/core";
import { isAllowedAnalyzer } from "./allowlist.js";
import { assertAnalyzerCommand, assertSafeArg, isolatedEnv } from "./policy.js";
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
    const env = isolatedEnv();
    expect(env.OMNIVIGIL_JWT_SECRET).toBeUndefined();
    expect(env.DATABASE_URL).toBeUndefined();
    expect(env.PATH).toBeDefined();
  });

  it("returns not-installed for a missing allowlisted analyzer without throwing", async () => {
    const result = await runSandboxed("slither", ["--version"], { timeoutMs: 3_000 });
    expect(result.runtime).toBe("process");
    expect(result.available === false || result.code !== undefined).toBe(true);
  });
});
