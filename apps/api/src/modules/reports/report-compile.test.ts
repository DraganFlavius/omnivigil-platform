import { describe, expect, it } from "vitest";
import type { Finding } from "@omnivigil/core";
import { buildReportInput, contentTypeFor, storedReportFormat, toActionableFinding } from "./report-compile";

const now = new Date("2026-09-16T00:00:00.000Z");

const finding: Finding = {
  id: "11111111-1111-4111-8111-111111111111",
  tenantId: "22222222-2222-4222-8222-222222222222",
  projectId: "33333333-3333-4333-8333-333333333333",
  assetId: "44444444-4444-4444-8444-444444444444",
  scanId: "55555555-5555-4555-8555-555555555555",
  title: "Missing access control",
  description: "Owner-only finding.",
  severity: "high",
  confidence: 88,
  cweIds: ["CWE-284"],
  swcIds: [],
  owaspCategories: ["A01:2021"],
  location: { kind: "source", filePath: "src/auth.ts", startLine: 10, endLine: 12 },
  impact: "Authorization bypass.",
  recommendation: "Enforce authorization on the handler.",
  references: [],
  evidence: { detectorId: "sast-missing-authz", engines: ["traditional"] },
  falsePositiveProbability: 8,
  status: "open",
  ackedAt: null,
  ackedBy: null,
  statusReason: null,
  statusChangedAt: null,
  statusChangedBy: null,
  exploitability: 9,
  impactScore: 8,
  assetCriticality: 9,
  priorityScore: 65,
  ownerAction: "Add an authorization check before the mutation.",
  patchSnippet: "if (!can(user, resource)) return 403;",
  clusterKey: "cluster-1",
  complianceMappings: [],
  engine: "traditional",
  detectorId: "sast-missing-authz",
  detectorVersion: "1",
  fingerprint: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  chainId: null,
  selector: null,
  functionName: null,
  firstSeenScanId: "55555555-5555-4555-8555-555555555555",
  lastSeenScanId: "55555555-5555-4555-8555-555555555555",
  consensusCount: 1,
  enginesAgreeing: ["traditional"],
  createdAt: now,
  updatedAt: now,
  createdBy: null,
  updatedBy: null,
};

describe("report compile helpers", () => {
  it("maps persisted findings into actionable report input", () => {
    const actionable = toActionableFinding(finding, "Portal", "web_app", "production");
    expect(actionable.detectorId).toBe("sast-missing-authz");
    expect(actionable.priorityScore).toBe(65);
    expect(actionable.ownerAction).toContain("authorization");
    const input = buildReportInput({
      title: "Assessment",
      tenantName: "Acme",
      projectName: "Portal",
      findings: [actionable],
      attackPaths: [],
    });
    expect(input.clusters).toHaveLength(1);
    expect(contentTypeFor("pdf")).toBe("application/pdf");
    expect(contentTypeFor("sarif")).toContain("sarif");
    expect(storedReportFormat("evidence_json")).toBe("json");
    expect(storedReportFormat("sarif")).toBe("sarif");
  });
});
