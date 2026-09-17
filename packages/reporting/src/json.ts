import { ETHICAL_CONSTRAINTS } from "@omnivigil/core";
import { executiveSummary, severityCounts } from "./summary.js";
import type { ReportInput, RenderedReport } from "./types.js";

export function renderJson(input: ReportInput): RenderedReport {
  const summary = executiveSummary(input);
  const payload = {
    title: input.title,
    tenantName: input.tenantName,
    projectName: input.projectName,
    generatedAt: input.generatedAt.toISOString(),
    classification: "owner-only",
    ethicalConstraints: ETHICAL_CONSTRAINTS,
    executiveSummary: summary,
    severity: severityCounts(input.findings),
    findings: input.findings.map((f) => ({
      title: f.title,
      detectorId: f.detectorId,
      severity: f.severity,
      confidence: f.confidence,
      confidenceScore:
        typeof f.evidence.confidenceScore === "number" ? f.evidence.confidenceScore : Number((f.confidence / 100).toFixed(3)),
      priorityScore: f.priorityScore,
      exploitability: f.exploitability,
      impactScore: f.impactScore,
      assetCriticality: f.assetCriticality,
      assetName: f.assetName,
      ownerAction: f.ownerAction,
      patchSnippet: f.patchSnippet,
      cweIds: f.cweIds,
      clusterKey: f.clusterKey,
    })),
    clusters: input.clusters,
    attackPaths: input.attackPaths,
    timeline: input.timeline,
  };
  return {
    format: "json",
    title: input.title,
    summary,
    body: JSON.stringify(payload, null, 2),
    contentType: "application/json",
  };
}
