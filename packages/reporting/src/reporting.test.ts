import { describe, expect, it } from "vitest";
import { compileReport } from "./compile.js";
import { renderPdfBytes } from "./pdf.js";
import type { ReportInput } from "./types.js";
import type { ActionableFinding } from "@omnivigil/correlation";

const finding: ActionableFinding = {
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
  location: { kind: "source", filePath: "app.ts", startLine: 4, endLine: 4 },
  impact: "script in origin",
  recommendation: "Use textContent.",
  references: ["https://cwe.mitre.org/data/definitions/79.html"],
  evidence: { detectorId: "xss-dom" },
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
  patchSnippet: "el.textContent = userInput;",
  clusterKey: "asset|CWE-79|xss",
};

const input: ReportInput = {
  title: "OmniVigil Assessment — Portal",
  tenantName: "Acme",
  projectName: "Portal",
  generatedAt: new Date("2026-09-16T00:00:00.000Z"),
  findings: [finding],
  clusters: [],
  attackPaths: [],
  timeline: [{ stage: "engines", status: "completed", durationMs: 12 }],
};

describe("reporting", () => {
  it("renders markdown with executive summary, deep-dive, roadmap, and owner action", () => {
    const md = compileReport(input, "markdown");
    expect(md.body).toMatch(/Executive Summary/);
    expect(md.body).toMatch(/Technical Deep-Dive/);
    expect(md.body).toMatch(/Prioritized Remediation Roadmap/);
    expect(md.body).toMatch(/Owner Action/);
    expect(md.body).toMatch(/Average AI confidence/);
    expect(md.body).not.toMatch(/exploit payload/i);
  });

  it("renders SARIF 2.1, JSON, CSV, and a PDF starting with %PDF", () => {
    const sarif = JSON.parse(compileReport(input, "sarif").body) as {
      version: string;
      $schema: string;
      runs: Array<{
        tool: { driver: { name: string; rules: Array<{ id: string }> } };
        results: Array<{ ruleId: string }>;
      }>;
    };
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.$schema).toContain("sarif-2.1.0");
    expect(sarif.runs[0]?.tool.driver.name).toBe("OmniVigil");
    expect(sarif.runs[0]?.tool.driver.rules.some((rule) => rule.id === "xss-dom")).toBe(true);
    expect(sarif.runs[0]?.results[0]?.ruleId).toBe("xss-dom");
    expect(compileReport(input, "json").body).toContain("sha256");
    expect(compileReport(input, "json").body).toContain("fingerprint");
    expect(compileReport(input, "csv").body.split("\n")[0]).toContain("ownerAction");
    const pdf = renderPdfBytes("T", [{ heading: "H", body: "Hello owner." }]);
    expect(Buffer.from(pdf.subarray(0, 5)).toString("ascii")).toBe("%PDF-");
    expect(compileReport(input, "pdf").body.length).toBeGreaterThan(40);
  });
});
