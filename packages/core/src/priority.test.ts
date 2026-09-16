import { describe, expect, it } from "vitest";
import {
  computePriorityScore,
  criticalityFromAsset,
  exploitabilityFromConfidence,
  impactFromSeverity,
} from "./priority.js";

describe("priority score", () => {
  it("computes Exploitability × Impact × Criticality / 10", () => {
    expect(computePriorityScore(10, 10, 10)).toBe(100);
    expect(computePriorityScore(5, 4, 5)).toBe(10);
    expect(computePriorityScore(1, 1, 1)).toBe(1);
  });

  it("maps severity and confidence onto 1–10 factors", () => {
    expect(impactFromSeverity("critical")).toBe(10);
    expect(impactFromSeverity("info")).toBe(1);
    expect(exploitabilityFromConfidence(92)).toBe(9);
    expect(criticalityFromAsset("contract", "production")).toBe(10);
    expect(criticalityFromAsset("repository", "development")).toBe(3);
  });
});
