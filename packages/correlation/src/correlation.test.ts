import { describe, expect, it } from "vitest";
import { correlate } from "./pipeline.js";
import { deduplicate } from "./dedup.js";
import type { NormalizedFinding } from "./types.js";

function finding(partial: Partial<NormalizedFinding> & Pick<NormalizedFinding, "detectorId" | "title">): NormalizedFinding {
  return {
    engine: "traditional",
    engines: ["omnivigil-sast"],
    description: partial.title,
    severity: "high",
    confidence: 70,
    cweIds: ["CWE-79"],
    swcIds: [],
    owaspCategories: ["A03:2021-Injection"],
    location: { kind: "source", filePath: "app.ts", startLine: 4, endLine: 4 },
    impact: "script in origin",
    recommendation: "encode output",
    references: ["https://cwe.mitre.org/data/definitions/79.html"],
    evidence: { detectorId: partial.detectorId },
    falsePositiveProbability: 20,
    assetId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    assetName: "Portal",
    assetType: "web_app",
    environment: "production",
    ...partial,
  };
}

describe("correlation", () => {
  it("deduplicates the same detector at the same location and boosts confidence", () => {
    const a = finding({ detectorId: "xss-dom", title: "XSS", engines: ["omnivigil-sast"] });
    const b = finding({ detectorId: "xss-dom", title: "XSS", engines: ["semgrep"], confidence: 80 });
    const merged = deduplicate([a, b]);
    expect(merged).toHaveLength(1);
    expect(merged[0]!.engines).toEqual(expect.arrayContaining(["omnivigil-sast", "semgrep"]));
    expect(merged[0]!.confidence).toBeGreaterThanOrEqual(80);
  });

  it("clusters related CWE/asset findings and scores priority", () => {
    const result = correlate([
      finding({ detectorId: "xss-dom", title: "XSS" }),
      finding({
        detectorId: "cross-domain-web3-bridge",
        title: "Web3 bridge",
        engine: "traditional",
        cweIds: ["CWE-829"],
        location: { kind: "source", filePath: "web3.ts", startLine: 1, endLine: 2 },
      }),
      finding({
        detectorId: "reentrancy-cei",
        title: "Reentrancy",
        engine: "blockchain",
        engines: ["omnivigil-static"],
        severity: "critical",
        cweIds: ["CWE-841"],
        assetId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        assetName: "Vault",
        assetType: "contract",
        location: {
          kind: "contract",
          chainId: 1,
          address: "0x0000000000000000000000000000000000000001",
        },
      }),
    ]);
    expect(result.findings.every((f) => f.priorityScore >= 1 && f.priorityScore <= 100)).toBe(true);
    expect(result.clusters.length).toBeGreaterThan(0);
    expect(result.attackPaths.some((p) => /cross-domain/i.test(p.title))).toBe(true);
    expect(result.findings[0]!.ownerAction.length).toBeGreaterThan(0);
  });
});
