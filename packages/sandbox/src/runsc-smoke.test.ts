/**
 * Linux CI smoke: boots runsc (or the wrapper) with a tiny job.json.
 * Only runs when OMNIVIGIL_SANDBOX_RUNTIME=runsc (set by the verify job step).
 * Does not fake PASS on Windows/Darwin.
 */
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { runEngineChildNode } from "./executor.js";

const enabled = process.env.OMNIVIGIL_SANDBOX_RUNTIME === "runsc";

describe.skipIf(!enabled)("runsc engine-child smoke", () => {
  it("boots wrapper/runsc and writes findings.json (empty array ok)", async () => {
    if (process.platform !== "linux") {
      throw new Error("runsc smoke must not PASS on Windows/Darwin (RESIDUAL host runtime)");
    }
    const dir = mkdtempSync(join(tmpdir(), "ov-runsc-smoke-"));
    const script = join(dir, "engine-child.js");
    const job = join(dir, "job.json");
    const out = join(dir, "findings.json");
    writeFileSync(
      script,
      `"use strict";
const fs = require("fs");
const job = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
if (process.env.DATABASE_URL || process.env.OMNIVIGIL_JWT_SECRET) process.exit(2);
fs.writeFileSync(job.outputPath, JSON.stringify({ findings: [], attackPaths: [] }));
`,
    );
    writeFileSync(job, JSON.stringify({ outputPath: out }));
    process.env.DATABASE_URL = "postgresql://must-not-leak";
    process.env.OMNIVIGIL_JWT_SECRET = "jwt-must-not-leak-32-bytes-min!!";

    const result = await runEngineChildNode(script, job, { cwd: dir, timeoutMs: 60_000 });
    expect(result.available).toBe(true);
    expect(result.code).toBe(0);
    expect(result.runtime).toBe("gvisor");
    const parsed = JSON.parse(readFileSync(out, "utf8")) as { findings: unknown[] };
    expect(Array.isArray(parsed.findings)).toBe(true);
    expect(parsed.findings).toEqual([]);
  });
});
