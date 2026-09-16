import { describe, expect, it } from "vitest";
import { DETECTOR_CATALOG } from "./catalog.js";

describe("detector catalog", () => {
  it("has unique ids and OWASP/CWE metadata", () => {
    const ids = DETECTOR_CATALOG.map((d) => d.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const entry of DETECTOR_CATALOG) {
      expect(entry.cweIds.length + entry.owasp.length).toBeGreaterThan(0);
      expect(entry.defaultConfidence).toBeGreaterThanOrEqual(50);
      expect(entry.beyondCommercial.length).toBeGreaterThan(10);
    }
  });
});
