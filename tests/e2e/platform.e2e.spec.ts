import { describe, expect, it } from "vitest";
import { runPlatformSmoke } from "../../scripts/e2e-smoketest.mjs";

describe("platform e2e smoke", () => {
  it("runs scan → correlation → reports → metrics", async () => {
    const result = await runPlatformSmoke();
    if (result?.skipped) {
      expect(result.skipped).toBe(true);
      return;
    }
    expect(result.ok).toBe(true);
    expect(result.findings).toBeGreaterThan(0);
    expect(result.attackPaths).toBeGreaterThan(0);
    expect(result.clustered).toBeGreaterThan(0);
    expect(result.metrics.findings).toBeGreaterThan(0);
  });
});
