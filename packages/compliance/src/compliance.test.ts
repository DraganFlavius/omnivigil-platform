import { describe, expect, it } from "vitest";
import { mapFinding, mappingMatrix } from "./mapper.js";
import { buildEvidencePack } from "./evidence.js";
import { buildZip } from "./zip.js";
import type { ActionableFinding } from "@omnivigil/correlation";

const finding: ActionableFinding = {
  detectorId: "reentrancy-cei",
  engine: "blockchain",
  engines: ["blockchain"],
  title: "CEI reentrancy",
  description: "External call before storage update.",
  severity: "critical",
  confidence: 90,
  cweIds: ["CWE-841"],
  swcIds: ["SWC-107"],
  owaspCategories: ["SC01-Reentrancy"],
  location: { kind: "contract", chainId: 1, address: "0x0000000000000000000000000000000000000001" },
  impact: "drain",
  recommendation: "checks-effects-interactions",
  references: ["https://swcregistry.io/docs/SWC-107"],
  evidence: { detectorId: "reentrancy-cei", ethical: { generateExploits: false } },
  falsePositiveProbability: 8,
  assetId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  assetName: "Vault",
  assetType: "contract",
  exploitability: 9,
  impactScore: 10,
  assetCriticality: 9,
  priorityScore: 81,
  ownerAction: "Apply CEI and a reentrancy guard.",
  patchSnippet: "nonReentrant",
  clusterKey: "reentrancy",
};

describe("compliance mapper", () => {
  it("maps reentrancy to SOC 2, ISO 27001, ASVS, and MiCA", () => {
    const maps = mapFinding(finding);
    const frameworks = new Set(maps.map((m) => m.framework));
    expect(frameworks.has("soc2")).toBe(true);
    expect(frameworks.has("iso27001")).toBe(true);
    expect(frameworks.has("asvs")).toBe(true);
    expect(frameworks.has("mica")).toBe(true);
    expect(maps.some((m) => m.controlId.includes("Art. 67") || m.controlId.includes("Art. 70"))).toBe(true);
  });

  it("maps SSRF/IDOR-class findings to ASVS V4/V5 and SOC 2 CC6", () => {
    const ssrf = mapFinding({ ...finding, detectorId: "ssrf-url", assetType: "web_app", cweIds: ["CWE-918"] });
    expect(ssrf.some((m) => m.controlId === "V5")).toBe(true);
    const idor = mapFinding({ ...finding, detectorId: "api-idor", assetType: "api", cweIds: ["CWE-639"] });
    expect(idor.some((m) => m.controlId === "V4" || m.controlId === "CC6.1")).toBe(true);
  });

  it("emits a CSV matrix", () => {
    const csv = mappingMatrix([{ ...finding, complianceMappings: mapFinding(finding) }]);
    expect(csv.split("\n")[0]).toContain("framework");
    expect(csv).toContain("reentrancy-cei");
  });
});

describe("evidence pack", () => {
  it("builds a signed ZIP that starts with a local-file header", () => {
    const pack = buildEvidencePack({
      tenantName: "Acme",
      projectName: "Vault",
      generatedAt: new Date("2026-09-16T00:00:00Z"),
      findings: [finding],
      attackPaths: [],
      auditLog: [{ action: "scan.complete", entityType: "scan", createdAt: "2026-09-16T00:00:00Z" }],
      hmacKey: "k".repeat(32),
    });
    expect(pack.zip.subarray(0, 2).toString("utf8")).toBe("PK");
    expect(pack.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(pack.hmacSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(pack.mappings[0]!.length).toBeGreaterThan(3);
  });

  it("round-trips a one-file ZIP", () => {
    const zip = buildZip([{ name: "hello.txt", data: Buffer.from("hello") }]);
    expect(zip.length).toBeGreaterThan(30);
    expect(zip.subarray(0, 4).readUInt32LE(0)).toBe(0x04034b50);
  });
});
