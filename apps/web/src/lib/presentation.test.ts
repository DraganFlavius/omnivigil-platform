import { describe, expect, it } from "vitest";
import { parseUnifiedDiff } from "./unified-diff";
import { ownerActionSteps } from "./owner-action";
import { scanMetrics } from "./scan-metrics";
import type { ApiFinding } from "./types";

describe("parseUnifiedDiff", () => {
  it("numbers added and removed lines from hunk headers", () => {
    const lines = parseUnifiedDiff(
      "--- a/app.ts\n+++ b/app.ts\n@@ -1,2 +1,2 @@\n-el.innerHTML = userInput;\n+el.textContent = userInput;\n",
    );
    expect(lines.find((line) => line.kind === "del")?.oldLine).toBe(1);
    expect(lines.find((line) => line.kind === "add")?.newLine).toBe(1);
    expect(lines.some((line) => line.kind === "hunk")).toBe(true);
  });
});

describe("ownerActionSteps", () => {
  it("splits numbered owner actions", () => {
    expect(ownerActionSteps("1. Replace innerHTML. 2. Add a regression test.")).toEqual([
      "Replace innerHTML.",
      "Add a regression test.",
    ]);
    expect(ownerActionSteps("1. Lock down SSRF.\n2. Restrict metadata endpoints.")).toEqual([
      "Lock down SSRF.",
      "Restrict metadata endpoints.",
    ]);
  });
});

describe("scanMetrics", () => {
  it("computes severity counts and average AI confidence", () => {
    const findings = [
      { severity: "critical", confidence: 90, confidenceScore: 0.9, falsePositiveProbability: 10, status: "open" },
      { severity: "high", confidence: 80, confidenceScore: 0.8, falsePositiveProbability: 20, status: "open" },
      { severity: "medium", confidence: 70, confidenceScore: 0.7, falsePositiveProbability: 90, status: "false_positive" },
    ] as ApiFinding[];
    const metrics = scanMetrics(findings);
    expect(metrics.critical).toBe(1);
    expect(metrics.high).toBe(1);
    expect(metrics.medium).toBe(1);
    expect(metrics.inScope).toBe(2);
    expect(metrics.averageConfidenceScore).toBe(0.8);
  });
});
