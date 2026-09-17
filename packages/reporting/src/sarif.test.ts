import { describe, expect, it } from "vitest";
import type { Finding, Scan } from "@omnivigil/core";
import type { ActionableFinding } from "@omnivigil/correlation";
import { compileScanReport } from "./compile.js";
import { reportInputFromScan } from "./from-core.js";
import { buildSarifLog } from "./sarif.js";
import { SARIF_SCHEMA_URI, SARIF_VERSION, type SarifLog } from "./sarif-types.js";
import type { ReportInput } from "./types.js";

const sourceFinding: ActionableFinding = {
  detectorId: "xss-dom",
  engine: "traditional",
  engines: ["omnivigil-sast"],
  title: "DOM XSS sink",
  description: "Untrusted data reaches innerHTML.",
  severity: "high",
  confidence: 80,
  cweIds: ["CWE-79"],
  swcIds: [],
  owaspCategories: ["A03:2021-Injection"],
  location: { kind: "source", filePath: "apps/web/src/app.ts", startLine: 4, endLine: 8 },
  impact: "script in origin",
  recommendation: "Use textContent.",
  references: ["https://cwe.mitre.org/data/definitions/79.html"],
  evidence: { detectorId: "xss-dom", confidenceScore: 0.8 },
  falsePositiveProbability: 18,
  assetId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  assetName: "Portal",
  assetType: "web_app",
  environment: "production",
  exploitability: 8,
  impactScore: 8,
  assetCriticality: 9,
  priorityScore: 58,
  ownerAction: "Replace innerHTML assignment with textContent and add a regression test.",
  patchSnippet: "--- a/app.ts\n+++ b/app.ts\n@@ -1,2 +1,2 @@\n-el.innerHTML = userInput;\n+el.textContent = userInput;\n",
  clusterKey: "asset|CWE-79|xss",
};

const contractFinding: ActionableFinding = {
  ...sourceFinding,
  detectorId: "reentrancy-cei",
  engine: "blockchain",
  engines: ["slither"],
  title: "Reentrancy before state update",
  description: "External call precedes storage write.",
  severity: "critical",
  confidence: 92,
  cweIds: ["CWE-841"],
  swcIds: ["SWC-107"],
  owaspCategories: [],
  location: { kind: "contract", chainId: 1, address: "0xAbCDEF0000000000000000000000000000000001" },
  assetId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
  assetName: "Vault",
  assetType: "contract",
  evidence: { detectorId: "reentrancy-cei", confidenceScore: 0.92 },
  falsePositiveProbability: 12,
  ownerAction: "Adopt checks-effects-interactions and a reentrancy guard.",
  patchSnippet: null,
  clusterKey: "vault|SWC-107",
};

const noisyFinding: ActionableFinding = {
  ...sourceFinding,
  detectorId: "generic-todo",
  title: "TODO comment flagged",
  description: "Scanner noise.",
  severity: "low",
  confidence: 20,
  falsePositiveProbability: 91,
  evidence: { detectorId: "generic-todo", confidenceScore: 0.2 },
  location: { kind: "source", filePath: "lib/notes.ts", startLine: 1, endLine: 1 },
  clusterKey: "noise|todo",
};

const input: ReportInput = {
  title: "OmniVigil Assessment — Portal",
  tenantName: "Acme",
  projectName: "Portal",
  generatedAt: new Date("2026-09-16T00:00:00.000Z"),
  scanId: "11111111-1111-4111-8111-111111111111",
  findings: [sourceFinding, contractFinding, noisyFinding],
  clusters: [],
  attackPaths: [],
  timeline: [],
};

function parseLog(): SarifLog {
  return buildSarifLog(input);
}

describe("buildSarifLog", () => {
  it("emits SARIF 2.1.0 with the public schema URI", () => {
    const log = parseLog();
    expect(log.version).toBe(SARIF_VERSION);
    expect(log.version).toBe("2.1.0");
    expect(log.$schema).toBe(SARIF_SCHEMA_URI);
    expect(log.runs).toHaveLength(1);
  });

  it("registers unique driver rules and indexes every result", () => {
    const log = parseLog();
    const driver = log.runs[0]!.tool.driver;
    expect(driver.name).toBe("OmniVigil");
    const ids = driver.rules.map((rule) => rule.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const result of log.runs[0]!.results) {
      expect(driver.rules[result.ruleIndex]?.id).toBe(result.ruleId);
      expect(ids).toContain(result.ruleId);
      expect(result.message.text.length).toBeGreaterThan(0);
      expect(result.locations[0]?.physicalLocation.artifactLocation.uri).toBeTruthy();
    }
  });

  it("maps source regions and on-chain URIs", () => {
    const log = parseLog();
    const xss = log.runs[0]!.results.find((result) => result.ruleId === "xss-dom");
    const reentrancy = log.runs[0]!.results.find((result) => result.ruleId === "reentrancy-cei");
    expect(xss?.locations[0]?.physicalLocation.region?.startLine).toBe(4);
    expect(xss?.locations[0]?.physicalLocation.region?.endLine).toBe(8);
    expect(xss?.locations[0]?.physicalLocation.artifactLocation.uri).toBe("apps/web/src/app.ts");
    expect(reentrancy?.locations[0]?.physicalLocation.artifactLocation.uri).toBe(
      "onchain://1/0xabcdef0000000000000000000000000000000001",
    );
    expect(xss?.fingerprints?.omnivigil).toMatch(/^[a-f0-9]{64}$/);
    expect(xss?.ruleId).toBe("xss-dom");
    expect(xss?.properties.detectorVersion).toBe("1");
    expect(xss?.properties.parser).toBe("unknown");
    expect(xss?.properties.engine).toBe("traditional");
    expect(xss?.properties.confidence).toBe(80);
  });

  it("records AI confidenceScore 0–1 and GitHub security-severity", () => {
    const log = parseLog();
    const xss = log.runs[0]!.results.find((result) => result.ruleId === "xss-dom");
    expect(xss?.properties.confidenceScore).toBe(0.8);
    expect(xss?.properties["security-severity"]).toBe("7.0");
    expect(xss?.level).toBe("error");
    expect(xss?.kind).toBe("fail");
  });

  it("marks likely false positives as review/note without exploit language", () => {
    const log = parseLog();
    const noisy = log.runs[0]!.results.find((result) => result.ruleId === "generic-todo");
    expect(noisy?.kind).toBe("review");
    expect(noisy?.level).toBe("note");
    const serialized = JSON.stringify(log);
    expect(serialized).not.toMatch(/exploit payload/i);
    expect(log.runs[0]!.automationDetails?.id).toBe(
      "omnivigil/scan/11111111-1111-4111-8111-111111111111",
    );
  });

  it("round-trips through JSON without schema drift", () => {
    const log = parseLog();
    const parsed = JSON.parse(JSON.stringify(log)) as SarifLog;
    expect(parsed.version).toBe("2.1.0");
    expect(parsed.runs[0]!.columnKind).toBe("utf16CodeUnits");
    expect(parsed.runs[0]!.invocations?.[0]?.executionSuccessful).toBe(true);
  });
});

describe("compileScanReport", () => {
  it("maps @omnivigil/core Finding + Scan into a valid SARIF document", () => {
    const scan: Pick<Scan, "id" | "engine" | "status"> = {
      id: "22222222-2222-4222-8222-222222222222",
      engine: "orchestrated",
      status: "completed",
    };
    const finding: Finding = {
      id: "33333333-3333-4333-8333-333333333333",
      tenantId: "44444444-4444-4444-8444-444444444444",
      projectId: "55555555-5555-4555-8555-555555555555",
      assetId: sourceFinding.assetId,
      scanId: scan.id,
      title: sourceFinding.title,
      description: sourceFinding.description,
      severity: "high",
      confidence: 80,
      confidenceScore: 0.8,
      cweIds: ["CWE-79"],
      swcIds: [],
      owaspCategories: ["A03:2021-Injection"],
      location: sourceFinding.location,
      impact: sourceFinding.impact,
      recommendation: sourceFinding.recommendation,
      references: sourceFinding.references,
      evidence: { detectorId: "xss-dom", confidenceScore: 0.8 },
      falsePositiveProbability: 18,
      status: "open",
      ackedAt: null,
      ackedBy: null,
      statusReason: null,
      statusChangedAt: null,
      statusChangedBy: null,
      exploitability: 8,
      impactScore: 8,
      assetCriticality: 9,
      priorityScore: 58,
      ownerAction: sourceFinding.ownerAction,
      patchSnippet: sourceFinding.patchSnippet,
      attackPathEdges: [{ from: "web-frontend-ssrf", to: "internal-api", label: "forged request" }],
      asset: { id: sourceFinding.assetId, name: "Portal", type: "web_app" },
      clusterKey: "asset|CWE-79|xss",
      complianceMappings: [],
      engine: "traditional",
      detectorId: "xss-dom",
      detectorVersion: "1",
      fingerprint: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      chainId: null,
      selector: null,
      functionName: null,
      firstSeenScanId: scan.id,
      lastSeenScanId: scan.id,
      consensusCount: 1,
      enginesAgreeing: ["traditional"],
      createdAt: new Date("2026-09-16T00:00:00.000Z"),
      updatedAt: new Date("2026-09-16T00:00:00.000Z"),
      createdBy: null,
      updatedBy: null,
    };
    const rendered = compileScanReport(scan, [finding], { tenantName: "Acme", projectName: "Portal" }, "sarif");
    const log = JSON.parse(rendered.body) as SarifLog;
    expect(log.version).toBe("2.1.0");
    expect(log.runs[0]!.results[0]!.ruleId).toBe("xss-dom");
    expect(log.runs[0]!.results[0]!.fingerprints?.omnivigil).toBe(finding.fingerprint);
    expect(log.runs[0]!.results[0]!.properties.detectorVersion).toBe("1");
    expect(log.runs[0]!.automationDetails?.id).toBe(`omnivigil/scan/${scan.id}`);
    const mapped = reportInputFromScan(scan, [finding], { tenantName: "Acme", projectName: "Portal" });
    expect(mapped.findings[0]!.assetName).toBe("Portal");
    expect(mapped.findings[0]!.evidence.confidenceScore).toBe(0.8);
  });
});
