import { describe, expect, it } from "vitest";
import { patchFor, refineFinding } from "./index.js";
import type { NormalizedFinding } from "@omnivigil/correlation";

const finding: NormalizedFinding = {
  detectorId: "xss-dom",
  engine: "traditional",
  engines: ["omnivigil-sast", "semgrep"],
  title: "XSS",
  description: "innerHTML",
  severity: "high",
  confidence: 78,
  cweIds: ["CWE-79"],
  swcIds: [],
  owaspCategories: [],
  location: { kind: "source", filePath: "app.ts", startLine: 1, endLine: 1 },
  impact: "xss",
  recommendation: "Use textContent.",
  references: [],
  evidence: {},
  falsePositiveProbability: 22,
  assetId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  assetName: "Portal",
  assetType: "web_app",
  environment: "production",
};

describe("refinement agents", () => {
  it("drafts owner actions and defensive patches without exploit language", () => {
    const refined = refineFinding(finding);
    expect(refined.patchSnippet).toContain("textContent");
    expect(refined.ownerAction).toMatch(/re-scan/i);
    expect(JSON.stringify(refined)).not.toMatch(/exploit payload/i);
    expect(refined.confidence).toBeGreaterThanOrEqual(finding.confidence);
    expect(refined.tokensEstimate).toBeGreaterThan(0);
    expect(refined.durationMs).toBeGreaterThanOrEqual(0);
  });

  it("has no patch catalog entry that looks like an attack", () => {
    expect(patchFor("sql-concat")).toMatch(/\$1/);
    expect(patchFor("sql-concat")).not.toMatch(/UNION SELECT/i);
  });
});
