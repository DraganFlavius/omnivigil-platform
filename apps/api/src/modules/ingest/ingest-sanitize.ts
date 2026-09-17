import type { FindingEngine, FindingLocation } from "@omnivigil/core";
import type { FindingDraftInput } from "../scans/finding-ingest";

interface IngestFinding {
  detectorId: string;
  detectorVersion: string;
  fingerprint: string;
  severity: FindingDraftInput["severity"];
  confidence: number;
  engine: FindingEngine;
  location: FindingLocation;
  title: string;
  description: string;
  recommendation?: string;
  evidence?: Record<string, unknown>;
}

const SECRETS_DETECTOR = "secrets-hardcoded";
const SECRETS_RECOMMENDATION =
  "Rotate the credential and store it in the owner vault. Do not keep the secret in source.";

export function sanitizeIngestEvidence(
  detectorId: string,
  evidence: Record<string, unknown> | undefined,
): Record<string, unknown> {
  const next = { ...(evidence ?? {}), detectorId };
  if (detectorId === SECRETS_DETECTOR && "snippet" in next) {
    delete next.snippet;
  }
  return next;
}

export function ingestFindingToDraft(finding: IngestFinding, assetId: string): FindingDraftInput {
  const secrets = finding.detectorId === SECRETS_DETECTOR;
  const recommendation = secrets ? SECRETS_RECOMMENDATION : (finding.recommendation ?? "");
  return {
    detectorId: finding.detectorId,
    engine: finding.engine,
    engines: [finding.engine],
    title: finding.title,
    description: finding.description,
    severity: finding.severity,
    confidence: finding.confidence,
    cweIds: [],
    swcIds: [],
    owaspCategories: [],
    location: finding.location,
    impact: "",
    recommendation,
    references: [],
    evidence: sanitizeIngestEvidence(finding.detectorId, finding.evidence),
    falsePositiveProbability: 10,
    assetId,
    exploitability: 5,
    impactScore: 5,
    assetCriticality: 5,
    priorityScore: 13,
    ownerAction: recommendation.slice(0, 500),
    patchSnippet: null,
    clusterKey: finding.detectorId,
  };
}
