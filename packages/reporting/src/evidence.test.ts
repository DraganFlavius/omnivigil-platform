import { describe, expect, it } from "vitest";
import { fingerprintFromFindingParts } from "@omnivigil/core";
import type { ActionableFinding } from "@omnivigil/correlation";
import { compileReport } from "./compile.js";
import { citationFindings, evidenceFindingsSha256, renderEvidencePack } from "./evidence.js";
import type { ReportInput } from "./types.js";

const xss: ActionableFinding = {
  detectorId: "xss-dom",
  engine: "traditional",
  engines: ["omnivigil-sast"],
  title: "DOM XSS sink",
  description: "Untrusted data reaches innerHTML.",
  severity: "high",
  confidence: 80,
  cweIds: ["CWE-79"],
  swcIds: [],
  owaspCategories: [],
  location: { kind: "source", filePath: "app.ts", startLine: 4, endLine: 4 },
  impact: "script in origin",
  recommendation: "Use textContent.",
  references: [],
  evidence: { detectorId: "xss-dom", parser: "ts-ast" },
  falsePositiveProbability: 18,
  assetId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  assetName: "Portal",
  assetType: "web_app",
  exploitability: 8,
  impactScore: 8,
  assetCriticality: 9,
  priorityScore: 58,
  ownerAction: "Replace innerHTML with textContent.",
  patchSnippet: "el.textContent = userInput;",
  clusterKey: "xss",
  fingerprint: fingerprintFromFindingParts({
    detectorId: "xss-dom",
    location: { kind: "source", filePath: "app.ts", startLine: 4, endLine: 4 },
    assetId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  }),
  detectorVersion: "1",
  parser: "ts-ast",
  status: "open",
  scanId: "55555555-5555-4555-8555-555555555555",
  firstSeenScanId: "55555555-5555-4555-8555-555555555555",
  lastSeenScanId: "55555555-5555-4555-8555-555555555555",
  consensusCount: 1,
};

const secret: ActionableFinding = {
  ...xss,
  detectorId: "secrets-hardcoded",
  title: "Hardcoded credential",
  description: "Embedded key material.",
  evidence: { detectorId: "secrets-hardcoded", parser: "ts-ast", snippet: "AKIAIOSFODNN7EXAMPLE" },
  patchSnippet: "AKIAIOSFODNN7EXAMPLE",
  clusterKey: "secrets",
  fingerprint: fingerprintFromFindingParts({
    detectorId: "secrets-hardcoded",
    location: xss.location,
    assetId: xss.assetId,
  }),
  parser: "ts-ast",
};

function input(findings: ActionableFinding[], generatedAt: Date): ReportInput {
  return {
    title: "Pack",
    tenantName: "Acme",
    projectName: "Portal",
    generatedAt,
    tenantId: "11111111-1111-4111-8111-111111111111",
    projectId: "22222222-2222-4222-8222-222222222222",
    scanId: "55555555-5555-4555-8555-555555555555",
    findings,
    clusters: [],
    attackPaths: [],
    timeline: [],
  };
}

describe("evidence pack", () => {
  it("sha256 is stable for the same findings array across generatedAt", () => {
    const a = renderEvidencePack(input([xss], new Date("2026-09-16T00:00:00.000Z")), "json");
    const b = renderEvidencePack(input([xss], new Date("2026-09-18T12:00:00.000Z")), "evidence_json");
    const parsedA = JSON.parse(a.body) as { sha256: string; findings: unknown[]; generatedAt: string };
    const parsedB = JSON.parse(b.body) as { sha256: string; findings: unknown[]; generatedAt: string };
    expect(parsedA.sha256).toBe(parsedB.sha256);
    expect(parsedA.sha256).toBe(evidenceFindingsSha256(citationFindings(input([xss], new Date()))));
    expect(parsedA.generatedAt).not.toBe(parsedB.generatedAt);
    expect(compileReport(input([xss], new Date()), "json").body).toContain(parsedA.sha256);
  });

  it("omits snippet on secrets-hardcoded rows", () => {
    const parsed = JSON.parse(renderEvidencePack(input([secret], new Date()), "evidence_json").body) as {
      findings: Array<Record<string, unknown>>;
    };
    expect(parsed.findings).toHaveLength(1);
    expect(parsed.findings[0]).not.toHaveProperty("snippet");
    expect(JSON.stringify(parsed.findings[0])).not.toContain("AKIA");
    expect(parsed.findings[0]?.detectorId).toBe("secrets-hardcoded");
  });
});
