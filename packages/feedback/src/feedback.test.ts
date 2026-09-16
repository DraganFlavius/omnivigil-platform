import { describe, expect, it } from "vitest";
import { ingestFeedback } from "./ingest.js";
import { applyFeedbackToScores, priorAdjustment } from "./scoring.js";
import { toJsonl, toTrainingExample } from "./dataset.js";

describe("feedback loop", () => {
  it("maps Confirm / False Positive / Mitigated onto finding statuses", () => {
    const confirm = ingestFeedback({
      findingId: "1",
      detectorId: "ssrf-url",
      assetType: "web_app",
      severity: "high",
      confidence: 80,
      falsePositiveProbability: 15,
      status: "open",
      cweIds: ["CWE-918"],
      locationKind: "source",
      decision: "confirm",
    });
    expect(confirm.nextStatus).toBe("confirmed");
    expect(confirm.confidence).toBeGreaterThan(80);
    const fp = ingestFeedback({ ...confirm, findingId: "1", detectorId: "ssrf-url", assetType: "web_app", severity: "high", confidence: 80, falsePositiveProbability: 15, status: "open", cweIds: ["CWE-918"], locationKind: "source", decision: "false_positive" });
    expect(fp.nextStatus).toBe("false_positive");
    expect(fp.falsePositiveProbability).toBeGreaterThan(15);
    const mit = ingestFeedback({
      findingId: "1",
      detectorId: "ssrf-url",
      assetType: "web_app",
      severity: "high",
      confidence: 80,
      falsePositiveProbability: 15,
      status: "open",
      cweIds: ["CWE-918"],
      locationKind: "source",
      decision: "mitigated",
    });
    expect(mit.nextStatus).toBe("remediated");
  });

  it("builds JSONL training examples without evidence payloads", () => {
    const example = toTrainingExample({
      detectorId: "reentrancy-cei",
      assetType: "contract",
      severity: "critical",
      confidence: 90,
      falsePositiveProbability: 8,
      cweIds: ["CWE-841"],
      locationKind: "contract",
      decision: "confirm",
    });
    const line = toJsonl([example]);
    expect(line).toContain("\"schemaVersion\":1");
    expect(line).not.toContain("payload");
    expect(line).not.toContain("exploit");
  });

  it("raises FP probability when a detector is frequently marked false positive", () => {
    const adjusted = priorAdjustment(
      { detectorId: "xss-dom", confirmations: 1, falsePositives: 8, mitigations: 1 },
      { confidence: 70, falsePositiveProbability: 20 },
    );
    expect(adjusted.falsePositiveProbability).toBeGreaterThan(20);
    expect(applyFeedbackToScores({ confidence: 70, falsePositiveProbability: 20 }, "confirm").confidence).toBeGreaterThan(
      70,
    );
  });
});
