import { chmodSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { AppError } from "@omnivigil/core";
import { isAllowedAnalyzer } from "./allowlist.js";
import {
  assertAnalyzerCommand,
  assertSafeArg,
  engineChildEnv,
  isolatedEnv,
  resolveEngineChildRuntime,
} from "./policy.js";
import {
  buildEngineChildInvocation,
  runEngineChildNode,
  runSandboxed,
} from "./executor.js";

const saved: Record<string, string | undefined> = {};

function stashEnv(keys: string[]) {
  for (const key of keys) {
    saved[key] = process.env[key];
  }
}

function restoreEnv(keys: string[]) {
  for (const key of keys) {
    if (saved[key] === undefined) delete process.env[key];
    else process.env[key] = saved[key];
  }
}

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

describe("engine-child runtime host|runsc", () => {
  const keys = [
    "OMNIVIGIL_SANDBOX_RUNTIME",
    "OMNIVIGIL_SANDBOX_FALLBACK",
    "OMNIVIGIL_RUNSC_BIN",
    "OMNIVIGIL_RUNSC_WRAPPER",
    "CI",
  ];

  afterEach(() => restoreEnv(keys));

  it("defaults to host (current spawn)", () => {
    stashEnv(keys);
    delete process.env.OMNIVIGIL_SANDBOX_RUNTIME;
    expect(resolveEngineChildRuntime()).toBe("host");
    expect(resolveEngineChildRuntime("process")).toBe("host");
    expect(resolveEngineChildRuntime("host")).toBe("host");
    expect(resolveEngineChildRuntime("runsc")).toBe("runsc");
  });

  it("runtime=host still spawns node engine-child.js", async () => {
    stashEnv(keys);
    process.env.OMNIVIGIL_SANDBOX_RUNTIME = "host";
    delete process.env.OMNIVIGIL_RUNSC_BIN;
    delete process.env.OMNIVIGIL_RUNSC_WRAPPER;
    const dir = mkdtempSync(join(tmpdir(), "ov-host-"));
    const script = join(dir, "engine-child.js");
    const job = join(dir, "job.json");
    const out = join(dir, "findings.json");
    writeFileSync(
      script,
      `const fs=require("fs");const j=JSON.parse(fs.readFileSync(process.argv[2],"utf8"));fs.writeFileSync(j.outputPath,JSON.stringify({findings:[],attackPaths:[]}));`,
    );
    writeFileSync(job, JSON.stringify({ outputPath: out }));
    const result = await runEngineChildNode(script, job, { cwd: dir, timeoutMs: 10_000 });
    expect(result.available).toBe(true);
    expect(result.code).toBe(0);
    expect(result.runtime).toBe("process");
  });

  it("runtime=runsc + binary missing + CI=true throws", async () => {
    stashEnv(keys);
    process.env.OMNIVIGIL_SANDBOX_RUNTIME = "runsc";
    process.env.CI = "true";
    process.env.OMNIVIGIL_RUNSC_BIN = join(tmpdir(), "missing-runsc-bin-omnivigil");
    process.env.OMNIVIGIL_RUNSC_WRAPPER = join(tmpdir(), "missing-runsc-wrapper-omnivigil");
    delete process.env.OMNIVIGIL_SANDBOX_FALLBACK;
    const dir = mkdtempSync(join(tmpdir(), "ov-ci-"));
    const script = join(dir, "engine-child.js");
    const job = join(dir, "job.json");
    writeFileSync(script, "process.exit(0)");
    writeFileSync(job, "{}");
    await expect(runEngineChildNode(script, job, { cwd: dir })).rejects.toThrow(/runsc/i);
  });

  it("runtime=runsc + stub runsc invokes wrapper/runsc args", async () => {
    stashEnv(keys);
    process.env.OMNIVIGIL_SANDBOX_RUNTIME = "runsc";
    delete process.env.CI;
    delete process.env.OMNIVIGIL_SANDBOX_FALLBACK;
    process.env.OMNIVIGIL_RUNSC_WRAPPER = join(tmpdir(), "no-wrapper-omnivigil");

    const dir = mkdtempSync(join(tmpdir(), "ov-stub-"));
    const script = join(dir, "engine-child.js");
    const job = join(dir, "job.json");
    const out = join(dir, "findings.json");
    const stub = join(dir, "runsc-stub");

    writeFileSync(
      script,
      `const fs=require("fs");const j=JSON.parse(fs.readFileSync(process.argv[2],"utf8"));fs.writeFileSync(j.outputPath,JSON.stringify({findings:[],attackPaths:[]}));`,
    );
    writeFileSync(job, JSON.stringify({ outputPath: out }));
    writeFileSync(
      stub,
      `#!/bin/sh\n# fake runsc: ignore sandbox flags, run the node child after --\nwhile [ "$#" -gt 0 ]; do\n  if [ "$1" = "--" ]; then shift; break; fi\n  shift\ndone\nexec "$@"\n`,
    );
    chmodSync(stub, 0o755);
    process.env.OMNIVIGIL_RUNSC_BIN = stub;

    const invocation = buildEngineChildInvocation(script, job, dir);
    expect(invocation.mode).toBe("runsc");
    const line = [invocation.command, ...invocation.args].join(" ");
    expect(line.includes("runsc") || invocation.args.some((a) => a.includes("runsc-engine-child"))).toBe(
      true,
    );
    expect(invocation.args).toContain("--network=none");

    if (process.platform === "win32") {
      // spawn of a shell stub without bash is Linux/CI-covered; argv shape is enough here.
      return;
    }

    const result = await runEngineChildNode(script, job, { cwd: dir, timeoutMs: 10_000 });
    expect(result.available).toBe(true);
    expect(result.code).toBe(0);
    expect(result.runtime).toBe("gvisor");
  });
});
