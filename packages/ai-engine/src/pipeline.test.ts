import { describe, expect, it } from "vitest";
import { computePriorityScore } from "@omnivigil/core";
import { heuristicFor } from "./heuristic.js";
import { MockLLMProvider } from "./providers/mock.js";
import { RefinementPipeline } from "./pipeline.js";
import { staticAnalystOutputSchema } from "./schemas.js";
import { toFindingEnrichment } from "./mapping.js";
import { findingKey } from "./keys.js";
import type { RawFinding, ScanTask } from "./types.js";

function finding(partial: Partial<RawFinding> & Pick<RawFinding, "detectorId" | "title" | "assetId" | "assetName" | "engine">): RawFinding {
  return {
    description: partial.description ?? partial.title,
    severity: partial.severity ?? "high",
    confidence: partial.confidence ?? 80,
    cweIds: partial.cweIds ?? ["CWE-79"],
    location: partial.location ?? { kind: "source", filePath: "app.ts", startLine: 4, endLine: 4 },
    impact: partial.impact ?? "xss",
    recommendation: partial.recommendation ?? "Use textContent.",
    falsePositiveProbability: partial.falsePositiveProbability ?? 15,
    assetType: partial.assetType ?? (partial.engine === "blockchain" ? "contract" : "web_app"),
    ...partial,
  };
}

const xss = finding({
  detectorId: "xss-dom",
  title: "DOM XSS",
  engine: "traditional",
  engines: ["omnivigil-sast", "semgrep"],
  assetId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
  assetName: "Portal",
  environment: "production",
});

const reentrancy = finding({
  detectorId: "reentrancy-cei",
  title: "Reentrancy",
  engine: "blockchain",
  engines: ["omnivigil-static"],
  severity: "critical",
  confidence: 92,
  cweIds: ["CWE-841"],
  location: { kind: "contract", chainId: 1, address: "0x0000000000000000000000000000000000000001" },
  impact: "drain",
  recommendation: "checks-effects-interactions",
  assetId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  assetName: "Vault",
  assetType: "contract",
});

const noise = finding({
  detectorId: "style-nit",
  title: "Style",
  engine: "traditional",
  severity: "info",
  confidence: 20,
  cweIds: [],
  assetId: xss.assetId,
  assetName: xss.assetName,
  location: { kind: "source", filePath: "app.ts", startLine: 90, endLine: 90 },
});

const fixtureHit = finding({
  detectorId: "sql-concat",
  title: "SQL concat",
  engine: "traditional",
  cweIds: ["CWE-89"],
  assetId: xss.assetId,
  assetName: xss.assetName,
  location: { kind: "source", filePath: "src/__tests__/db.spec.ts", startLine: 2, endLine: 2 },
});

function task(findings: RawFinding[]): ScanTask {
  return {
    scanId: "scan-e2e",
    projectName: "Portal",
    findings,
    sources: {
      "app.ts": "el.innerHTML = userInput;\nconst jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ.signaturexx';\n",
    },
    documentation: "Auth middleware requireAuth wraps /admin.",
  };
}

describe("RefinementPipeline", () => {
  it("runs all four agent phases with mocked LLM structured output and maps to Finding enrichment", async () => {
    let analystPayload: unknown;
    const pipeline = new RefinementPipeline({
      provider: new MockLLMProvider({
        StaticAnalyst: (payload) => {
          analystPayload = payload;
          return heuristicFor("StaticAnalyst", payload);
        },
      }),
    });
    const result = await pipeline.run(task([xss, reentrancy, noise, fixtureHit]));

    expect(result.phases).toEqual([
      "preprocess",
      "static_analyst",
      "semantic_reasoner",
      "attacker_simulator",
      "remediation",
      "map",
      "done",
    ]);
    expect(result.dropped.some((d) => d.key.includes("style-nit"))).toBe(true);
    expect(result.findings.some((f) => f.detectorId === "style-nit")).toBe(false);

    const xssRefined = result.findings.find((f) => f.detectorId === "xss-dom");
    expect(xssRefined).toBeDefined();
    expect(xssRefined!.confidenceScore).toBeGreaterThan(0);
    expect(xssRefined!.confidenceScore).toBeLessThanOrEqual(1);
    expect(xssRefined!.confidence).toBe(Math.round(xssRefined!.confidenceScore * 100));
    expect(xssRefined!.remediationPatch).toMatch(/^--- /m);
    expect(xssRefined!.patchSnippet).toBe(xssRefined!.remediationPatch);
    expect(xssRefined!.ownerAction).toMatch(/1\. /);
    expect(xssRefined!.attackPathEdges.length).toBeGreaterThan(0);

    const fixture = result.findings.find((f) => f.detectorId === "sql-concat");
    expect(fixture?.disposition).toBe("false_positive");
    expect(result.audit.some((e) => e.decision === "false_positive")).toBe(true);

    expect(result.attackPaths.some((p) => p.edges.length > 0 && /contract/i.test(p.title + p.description))).toBe(true);
    expect(JSON.stringify(result)).not.toMatch(/exploit payload/i);
    expect(JSON.stringify(analystPayload)).not.toContain("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9");

    const enrichment = toFindingEnrichment(xssRefined!);
    expect(enrichment.priorityScore).toBe(
      computePriorityScore(enrichment.exploitability, enrichment.impactScore, enrichment.assetCriticality),
    );
    expect(enrichment.priorityScore).toBeGreaterThanOrEqual(1);
  });

  it("validates Zod schemas and falls back when the LLM returns invalid JSON", async () => {
    const pipeline = new RefinementPipeline({
      provider: new MockLLMProvider({
        StaticAnalyst: () => ({ drop: "not-an-array" }),
      }),
    });
    const result = await pipeline.run(task([xss]));
    expect(result.findings.some((f) => f.detectorId === "xss-dom")).toBe(true);
    expect(result.audit.some((e) => e.agent === "StaticAnalyst" && e.decision === "heuristic_fallback")).toBe(true);
  });

  it("parses a schema-valid StaticAnalyst payload", () => {
    const parsed = staticAnalystOutputSchema.parse({
      clusters: [
        {
          key: "c1",
          memberKeys: [findingKey(xss)],
          representativeKey: findingKey(xss),
          reason: "same sink",
        },
      ],
      drop: [],
    });
    expect(parsed.clusters).toHaveLength(1);
  });
});
