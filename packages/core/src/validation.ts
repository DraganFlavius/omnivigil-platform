import { z } from "zod";
import { MAX_CONFIDENCE, MIN_CONFIDENCE } from "./constants.js";
import { computePriorityScore, exploitabilityFromConfidence, impactFromSeverity } from "./priority.js";
import { FINDING_STATUSES, SEVERITIES } from "./enums.js";
import { AppError } from "./errors.js";
import type { Finding } from "./models/finding.js";
import { findingLocationSchema } from "./schemas.js";

const findingInputSchema = z.object({
  id: z.string().uuid(),
  tenantId: z.string().uuid(),
  projectId: z.string().uuid(),
  assetId: z.string().uuid(),
  scanId: z.string().uuid(),
  title: z.string().trim().min(1).max(240),
  description: z.string().trim().min(1).max(20_000),
  severity: z.enum(SEVERITIES),
  confidence: z.number().int().min(MIN_CONFIDENCE).max(MAX_CONFIDENCE),
  cweIds: z.array(z.string().regex(/^CWE-\d+$/)).max(32),
  swcIds: z.array(z.string().regex(/^SWC-\d+$/)).max(32),
  owaspCategories: z.array(z.string().min(1).max(64)).max(32),
  location: findingLocationSchema,
  impact: z.string().trim().min(1).max(10_000),
  recommendation: z.string().trim().min(1).max(10_000),
  references: z.array(z.string().url()).max(32),
  evidence: z.record(z.unknown()),
  falsePositiveProbability: z.number().int().min(MIN_CONFIDENCE).max(MAX_CONFIDENCE),
  status: z.enum(FINDING_STATUSES),
  ackedAt: z.date().nullable().optional(),
  ackedBy: z.string().uuid().nullable().optional(),
  statusReason: z.string().max(500).nullable().optional(),
  statusChangedAt: z.date().nullable().optional(),
  statusChangedBy: z.string().uuid().nullable().optional(),
  exploitability: z.number().int().min(1).max(10).optional(),
  impactScore: z.number().int().min(1).max(10).optional(),
  assetCriticality: z.number().int().min(1).max(10).optional(),
  priorityScore: z.number().int().min(0).max(100).optional(),
  ownerAction: z.string().max(10_000).optional(),
  patchSnippet: z.string().max(20_000).nullable().optional(),
  clusterKey: z.string().max(240).nullable().optional(),
  engine: z.enum(["blockchain", "traditional", "ai", "correlation"]).optional(),
  detectorId: z.string().min(1).max(120).optional(),
  detectorVersion: z.string().min(1).max(32).optional(),
  fingerprint: z.string().min(1).max(64).optional(),
  chainId: z.number().int().positive().nullable().optional(),
  selector: z.string().max(16).nullable().optional(),
  functionName: z.string().max(120).nullable().optional(),
  firstSeenScanId: z.string().uuid().optional(),
  lastSeenScanId: z.string().uuid().optional(),
  consensusCount: z.number().int().positive().optional(),
  enginesAgreeing: z.array(z.string().min(1).max(64)).optional(),
  complianceMappings: z
    .array(
      z.object({
        framework: z.enum(["soc2", "iso27001", "asvs", "mica"]),
        controlId: z.string().min(1).max(64),
        controlTitle: z.string().min(1).max(240),
        rationale: z.string().min(1).max(2000),
      }),
    )
    .max(64)
    .optional(),
  createdAt: z.date(),
  updatedAt: z.date(),
  createdBy: z.string().uuid().nullable(),
  updatedBy: z.string().uuid().nullable(),
});

export function assertTenantScope(
  entityTenantId: string,
  principalTenantId: string,
): void {
  if (entityTenantId !== principalTenantId) {
    throw new AppError(
      "tenant_mismatch",
      "resource does not belong to the authenticated tenant",
    );
  }
}

export function parseFinding(input: unknown): Finding {
  const parsed = findingInputSchema.safeParse(input);
  if (!parsed.success) {
    throw new AppError("validation_error", "invalid finding", parsed.error.flatten());
  }
  const exploitability = parsed.data.exploitability ?? exploitabilityFromConfidence(parsed.data.confidence);
  const impactScore = parsed.data.impactScore ?? impactFromSeverity(parsed.data.severity);
  const assetCriticality = parsed.data.assetCriticality ?? 5;
  return {
    ...parsed.data,
    exploitability,
    impactScore,
    assetCriticality,
    priorityScore: parsed.data.priorityScore ?? computePriorityScore(exploitability, impactScore, assetCriticality),
    ownerAction: parsed.data.ownerAction ?? parsed.data.recommendation,
    patchSnippet: parsed.data.patchSnippet ?? null,
    clusterKey: parsed.data.clusterKey ?? null,
    complianceMappings: parsed.data.complianceMappings ?? [],
    engine: parsed.data.engine ?? "blockchain",
    detectorId: parsed.data.detectorId ?? "unknown",
    detectorVersion: parsed.data.detectorVersion ?? "1",
    fingerprint: parsed.data.fingerprint ?? "",
    chainId: parsed.data.chainId ?? null,
    selector: parsed.data.selector ?? null,
    functionName: parsed.data.functionName ?? null,
    firstSeenScanId: parsed.data.firstSeenScanId ?? parsed.data.scanId,
    lastSeenScanId: parsed.data.lastSeenScanId ?? parsed.data.scanId,
    consensusCount: parsed.data.consensusCount ?? 1,
    enginesAgreeing: parsed.data.enginesAgreeing ?? [],
    ackedAt: parsed.data.ackedAt ?? null,
    ackedBy: parsed.data.ackedBy ?? null,
    statusReason: parsed.data.statusReason ?? null,
    statusChangedAt: parsed.data.statusChangedAt ?? null,
    statusChangedBy: parsed.data.statusChangedBy ?? null,
  };
}

export function isTerminalFindingStatus(status: Finding["status"]): boolean {
  return (
    status === "remediated" ||
    status === "accepted_risk" ||
    status === "false_positive" ||
    status === "suppressed"
  );
}
