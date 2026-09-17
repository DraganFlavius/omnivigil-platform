import {
  AppError,
  type AssetType,
  type Finding,
  type FindingLocation,
  type ReportFormat,
  type Severity,
} from "@omnivigil/core";
import type { ActionableFinding, CorrelatedAttackPath, FindingCluster } from "@omnivigil/correlation";
import type { ReportFormat as PrismaReportFormat } from "@prisma/client";
import { compileReport, type ReportInput } from "@omnivigil/reporting";

export function storedReportFormat(format: ReportFormat): PrismaReportFormat {
  switch (format) {
    case "evidence_json":
      return "json";
    case "json":
    case "markdown":
    case "pdf":
    case "sarif":
    case "csv":
      return format;
  }
}

export function contentTypeFor(format: ReportFormat): string {
  if (format === "pdf") return "application/pdf";
  if (format === "csv") return "text/csv; charset=utf-8";
  if (format === "sarif") return "application/sarif+json";
  if (format === "json" || format === "evidence_json") return "application/json";
  return "text/markdown; charset=utf-8";
}

export function detectorIdOf(finding: Finding): string {
  const value = finding.evidence.detectorId;
  return typeof value === "string" && value.length > 0 ? value : finding.id;
}

export function enginesOf(finding: Finding): string[] {
  const value = finding.evidence.engines;
  if (Array.isArray(value) && value.every((item) => typeof item === "string")) {
    return value;
  }
  return [];
}

export function engineFamilyOf(finding: Finding): "blockchain" | "traditional" {
  const engines = enginesOf(finding);
  if (engines.includes("blockchain") || engines.some((e) => e.includes("slither") || e.includes("mythril"))) {
    return "blockchain";
  }
  return "traditional";
}

export function toActionableFinding(
  finding: Finding,
  assetName: string,
  assetType: AssetType,
  environment?: "production" | "staging" | "development",
): ActionableFinding {
  return {
    detectorId: finding.detectorId || detectorIdOf(finding),
    engine: engineFamilyOf(finding),
    engines: enginesOf(finding),
    title: finding.title,
    description: finding.description,
    severity: finding.severity,
    confidence: finding.confidence,
    cweIds: finding.cweIds,
    swcIds: finding.swcIds,
    owaspCategories: finding.owaspCategories,
    location: finding.location as FindingLocation,
    impact: finding.impact,
    recommendation: finding.recommendation,
    references: finding.references,
    evidence: finding.evidence,
    falsePositiveProbability: finding.falsePositiveProbability,
    assetId: finding.assetId,
    assetName,
    assetType,
    environment,
    exploitability: finding.exploitability,
    impactScore: finding.impactScore,
    assetCriticality: finding.assetCriticality,
    priorityScore: finding.priorityScore,
    ownerAction: finding.ownerAction,
    patchSnippet: finding.detectorId === "secrets-hardcoded" ? null : finding.patchSnippet,
    clusterKey: finding.clusterKey ?? finding.id,
    fingerprint: finding.fingerprint,
    detectorVersion: finding.detectorVersion,
    parser: typeof finding.evidence.parser === "string" ? finding.evidence.parser : undefined,
    status: finding.status,
    scanId: finding.scanId,
    firstSeenScanId: finding.firstSeenScanId,
    lastSeenScanId: finding.lastSeenScanId,
    consensusCount: finding.consensusCount,
  };
}

export function clustersFrom(findings: ActionableFinding[]): FindingCluster[] {
  const byKey = new Map<string, FindingCluster>();
  for (let index = 0; index < findings.length; index += 1) {
    const finding = findings[index]!;
    const existing = byKey.get(finding.clusterKey);
    if (existing) {
      existing.findingIndexes.push(index);
      existing.detectorIds.push(finding.detectorId);
      if (!existing.engines.includes(finding.engine)) existing.engines.push(finding.engine);
      continue;
    }
    byKey.set(finding.clusterKey, {
      key: finding.clusterKey,
      title: finding.title,
      detectorIds: [finding.detectorId],
      findingIndexes: [index],
      engines: [finding.engine],
      cweIds: finding.cweIds,
      severity: finding.severity,
    });
  }
  return [...byKey.values()];
}

export function pathsFrom(rows: Array<{
  title: string;
  description: string;
  severity: Severity;
  nodes: unknown;
  edges: unknown;
  findingIds: string[];
}>): CorrelatedAttackPath[] {
  return rows.map((row) => ({
    title: row.title,
    description: row.description,
    severity: row.severity,
    detectorIds: row.findingIds,
    nodes: row.nodes as CorrelatedAttackPath["nodes"],
    edges: row.edges as CorrelatedAttackPath["edges"],
  }));
}

export function buildReportInput(opts: {
  title: string;
  tenantName: string;
  projectName: string;
  findings: ActionableFinding[];
  attackPaths: CorrelatedAttackPath[];
  timeline?: ReportInput["timeline"];
  tenantId?: string;
  projectId?: string;
  scanId?: string;
}): ReportInput {
  if (!opts.tenantName) {
    throw new AppError("validation_error", "tenant name is required for a report");
  }
  return {
    title: opts.title,
    tenantName: opts.tenantName,
    projectName: opts.projectName,
    generatedAt: new Date(),
    tenantId: opts.tenantId,
    projectId: opts.projectId,
    scanId: opts.scanId,
    findings: opts.findings,
    clusters: clustersFrom(opts.findings),
    attackPaths: opts.attackPaths,
    timeline: opts.timeline ?? [],
  };
}

export function renderOwnerReport(input: ReportInput, format: ReportFormat) {
  return compileReport(input, format);
}
