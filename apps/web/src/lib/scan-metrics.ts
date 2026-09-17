import { readConfidenceScore } from "@omnivigil/core";
import type { ApiFinding, SeverityCounts } from "./types";

export function findingConfidenceScore(
  finding: Pick<ApiFinding, "confidence" | "confidenceScore" | "evidence">,
): number {
  if (typeof finding.confidenceScore === "number") {
    return Math.min(1, Math.max(0, finding.confidenceScore));
  }
  return readConfidenceScore(finding.confidence, finding.evidence);
}

export interface ScanOverviewMetrics {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  open: number;
  total: number;
  inScope: number;
  averageConfidenceScore: number;
  averageConfidencePercent: number;
}

export function scanMetrics(findings: ApiFinding[]): ScanOverviewMetrics {
  const severity: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  let scoreSum = 0;
  let open = 0;
  let inScope = 0;
  for (const finding of findings) {
    severity[finding.severity] += 1;
    scoreSum += findingConfidenceScore(finding);
    if (finding.status === "open" || finding.status === "confirmed") open += 1;
    if (finding.falsePositiveProbability <= 80) inScope += 1;
  }
  const averageConfidenceScore = findings.length
    ? Math.round((scoreSum / findings.length) * 1000) / 1000
    : 0;
  return {
    ...severity,
    open,
    total: findings.length,
    inScope,
    averageConfidenceScore,
    averageConfidencePercent: Math.round(averageConfidenceScore * 1000) / 10,
  };
}
