import {
  confidenceScoreFrom,
  readConfidenceScore,
  type AssetType,
  type Finding,
  type Scan,
} from "@omnivigil/core";
import type { ActionableFinding, CorrelatedAttackPath, FindingCluster } from "@omnivigil/correlation";
import type { ReportInput } from "./types.js";

export interface ScanReportAsset {
  id: string;
  name: string;
  type: AssetType;
}

export interface ScanReportContext {
  tenantName: string;
  projectName: string;
  tenantId?: string;
  projectId?: string;
  assets?: ScanReportAsset[];
  attackPaths?: CorrelatedAttackPath[];
  generatedAt?: Date;
}

function detectorIdOf(finding: Finding): string {
  const value = finding.evidence.detectorId;
  return typeof value === "string" && value.length > 0 ? value : finding.id;
}

function enginesOf(finding: Finding): string[] {
  const value = finding.evidence.engines;
  if (Array.isArray(value) && value.every((item) => typeof item === "string")) {
    return value;
  }
  return [];
}

function engineFamilyOf(finding: Finding): ActionableFinding["engine"] {
  if (finding.location.kind === "contract") return "blockchain";
  const engines = enginesOf(finding);
  if (engines.includes("blockchain") || engines.some((item) => item.includes("slither") || item.includes("mythril"))) {
    return "blockchain";
  }
  return "traditional";
}

function assetOf(
  finding: Finding,
  assets: Map<string, ScanReportAsset>,
): { name: string; type: AssetType } {
  if (finding.asset) return { name: finding.asset.name, type: finding.asset.type };
  const hit = assets.get(finding.assetId);
  if (hit) return { name: hit.name, type: hit.type };
  return {
    name: finding.assetId,
    type: finding.location.kind === "contract" ? "contract" : "web_app",
  };
}

export function toActionableFinding(
  finding: Finding,
  assets: Map<string, ScanReportAsset> = new Map(),
): ActionableFinding {
  const asset = assetOf(finding, assets);
  const score = finding.confidenceScore ?? readConfidenceScore(finding.confidence, finding.evidence);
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
    location: finding.location,
    impact: finding.impact,
    recommendation: finding.recommendation,
    references: finding.references,
    evidence: {
      ...finding.evidence,
      confidenceScore: score,
      ...(finding.attackPathEdges ? { attackPathEdges: finding.attackPathEdges } : {}),
    },
    falsePositiveProbability: finding.falsePositiveProbability,
    assetId: finding.assetId,
    assetName: asset.name,
    assetType: asset.type,
    exploitability: finding.exploitability,
    impactScore: finding.impactScore,
    assetCriticality: finding.assetCriticality,
    priorityScore: finding.priorityScore,
    ownerAction: finding.ownerAction,
    patchSnippet: finding.patchSnippet,
    clusterKey: finding.clusterKey ?? finding.id,
    complianceMappings: finding.complianceMappings,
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

/**
 * Build a ReportInput from a persisted Scan and its core Finding records.
 */
export function reportInputFromScan(
  scan: Pick<Scan, "id" | "engine" | "status">,
  findings: Finding[],
  context: ScanReportContext,
): ReportInput {
  const assets = new Map((context.assets ?? []).map((asset) => [asset.id, asset]));
  const actionable = findings.map((finding) => toActionableFinding(finding, assets));
  return {
    title: `OmniVigil assessment — ${context.projectName} — scan ${scan.id.slice(0, 8)}`,
    tenantName: context.tenantName,
    projectName: context.projectName,
    generatedAt: context.generatedAt ?? new Date(),
    tenantId: context.tenantId,
    projectId: context.projectId,
    scanId: scan.id,
    scanEngine: scan.engine,
    scanStatus: scan.status,
    findings: actionable,
    clusters: clustersFrom(actionable),
    attackPaths: context.attackPaths ?? [],
    timeline: [],
  };
}

export function averageConfidenceScore(findings: Array<{ confidence: number; evidence?: Record<string, unknown> }>): number {
  if (findings.length === 0) return 0;
  const total = findings.reduce(
    (sum, finding) => sum + (readConfidenceScore(finding.confidence, finding.evidence) || confidenceScoreFrom(finding.confidence)),
    0,
  );
  return Math.round((total / findings.length) * 1000) / 1000;
}
