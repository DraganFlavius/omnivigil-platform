import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { describe, expect, it } from "vitest";
import {
  assertRepoOnAllowlist,
  collectDashboardSources,
  parseAllowlistedRepo,
} from "./github-import";

const ALLOW = "github.com/Neuromesh-Security/neuromesh";

describe("github source allowlist", () => {
  it("normalizes the Neuromesh dashboard repo", () => {
    const parsed = parseAllowlistedRepo("https://github.com/Neuromesh-Security/neuromesh.git");
    expect(parsed.cloneUrl).toBe("https://github.com/Neuromesh-Security/neuromesh.git");
    expect(parsed.owner).toBe("Neuromesh-Security");
    expect(parsed.name).toBe("neuromesh");
  });

  it("rejects a non-allowlisted repo URL", () => {
    expect(() => assertRepoOnAllowlist("https://github.com/evil/exfil", ALLOW)).toThrow(
      /not on the source allowlist/,
    );
  });

  it("rejects a non-github host", () => {
    expect(() => parseAllowlistedRepo("https://example.com/Neuromesh-Security/neuromesh")).toThrow(
      /only github.com/,
    );
  });
});

describe("dashboard source collect", () => {
  it("copies only ts/tsx/js/jsx under apps/security-dashboard", () => {
    const root = mkdtempSync(join(tmpdir(), "ov-dash-"));
    const dash = join(root, "apps", "security-dashboard", "src");
    mkdirSync(dash, { recursive: true });
    writeFileSync(join(dash, "app.tsx"), "export const App = () => null;");
    writeFileSync(join(dash, "util.js"), "export const n = 1;");
    writeFileSync(join(dash, "readme.md"), "# no");
    mkdirSync(join(root, "apps", "api"), { recursive: true });
    writeFileSync(join(root, "apps", "api", "main.ts"), "console.log(1)");
    const files = collectDashboardSources(root);
    expect(files.map((row) => row.path).sort()).toEqual([
      "apps/security-dashboard/src/app.tsx",
      "apps/security-dashboard/src/util.js",
    ]);
  });
});
