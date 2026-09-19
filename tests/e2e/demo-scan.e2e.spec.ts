import { describe, expect, it } from "vitest";
import { DEMO_SCAN_LIVE_CMD, runDemoScanLive } from "../../scripts/demo-scan-live.mjs";

describe("demo-scan live persist", () => {
  it("solidity-reentrancy → reentrancy-cei; js-xss → xss-dom; flag off → 403", async () => {
    try {
      const result = await runDemoScanLive();
      expect(result.ok).toBe(true);
      expect(result.detectorIds).toEqual(["reentrancy-cei", "xss-dom"]);
      expect(result.solidity.scanId).toMatch(
        /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
      );
      expect(result.js.scanId).toMatch(
        /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
      );
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      throw new Error(`FAIL\n${message}\nProve locally: ${DEMO_SCAN_LIVE_CMD}`);
    }
  }, 300_000);
});
