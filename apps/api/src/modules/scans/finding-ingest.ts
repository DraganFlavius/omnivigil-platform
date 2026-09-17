import {
  DETECTOR_VERSION,
  fingerprintFromFindingParts,
  type FindingEngine,
  type FindingLocation,
  type FindingStatus,
} from "@omnivigil/core";
import type { Prisma } from "@prisma/client";

export function decideFindingPersist(
  existing: { status: FindingStatus } | null,
): "insert" | "update" | "regress" | "fp_regress" {
  if (!existing) return "insert";
  if (existing.status === "false_positive") return "fp_regress";
  if (existing.status === "remediated") return "regress";
  return "update";
}

export function producingEngine(draft: {
  engine?: string;
  engines?: string[];
}): FindingEngine {
  const engines = draft.engines ?? [];
  if (engines.some((engine) => /ai/i.test(engine))) return "ai";
  if (engines.some((engine) => /correlat/i.test(engine))) return "correlation";
  if (draft.engine === "traditional") return "traditional";
  return "blockchain";
}

export interface FindingDraftInput {
  detectorId: string;
  engine?: string;
  engines?: string[];
  title: string;
  description: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  confidence: number;
  cweIds: string[];
  swcIds: string[];
  owaspCategories: string[];
  location: FindingLocation;
  impact: string;
  recommendation: string;
  references: string[];
  evidence: Record<string, unknown>;
  falsePositiveProbability: number;
  assetId: string;
  exploitability: number;
  impactScore: number;
  assetCriticality: number;
  priorityScore: number;
  ownerAction: string;
  patchSnippet: string | null;
  clusterKey: string;
  complianceMappings?: unknown;
}

export interface AssetIdentity {
  id: string;
  type: string;
  chainId: number | null;
  address: string | null;
}

/**
 * Unique (tenantId, fingerprint) for every status. Always UPDATE the existing
 * row. A false_positive match records evidence.regressedAt and audit
 * finding.regressed but does not reopen until an analyst confirms.
 */
export async function upsertFindingDraft(
  tx: Prisma.TransactionClient,
  args: {
    tenantId: string;
    scanId: string;
    projectId: string;
    actorUserId: string | null;
    draft: FindingDraftInput;
    asset: AssetIdentity;
    attackPathEdges: unknown;
  },
): Promise<{ id: string; action: "insert" | "update" | "regress" | "fp_regress"; fingerprint: string; detectorId: string; severity: FindingDraftInput["severity"]; confidence: number; location: FindingLocation }> {
  const selector =
    args.draft.location.kind === "contract" ? args.draft.location.functionSelector ?? null : null;
  const chainId =
    args.asset.chainId ??
    (args.draft.location.kind === "contract" ? args.draft.location.chainId : null);
  const address =
    args.asset.address ??
    (args.draft.location.kind === "contract" ? args.draft.location.address : null);
  const fingerprint = fingerprintFromFindingParts({
    detectorId: args.draft.detectorId,
    location: args.draft.location,
    assetId: args.draft.assetId,
    chainId,
    address,
    selector,
  });
  const engine = producingEngine(args.draft);
  const enginesAgreeing = Array.from(
    new Set([engine, ...(args.draft.engines ?? []).map((item) => item.slice(0, 64))]),
  );
  const functionName =
    typeof args.draft.evidence.functionName === "string" ? args.draft.evidence.functionName : null;

  const existing = await tx.finding.findFirst({
    where: { tenantId: args.tenantId, fingerprint },
  });
  const action = decideFindingPersist(existing ? { status: existing.status } : null);
  const keepFalsePositive = action === "fp_regress";
  const status: FindingStatus = keepFalsePositive
    ? "false_positive"
    : args.draft.falsePositiveProbability >= 80
      ? "false_positive"
      : action === "regress"
        ? "open"
        : (existing?.status ?? "open");

  const priorEvidence =
    existing && existing.evidence && typeof existing.evidence === "object" && !Array.isArray(existing.evidence)
      ? (existing.evidence as Record<string, unknown>)
      : {};
  const evidence = {
    ...priorEvidence,
    ...args.draft.evidence,
    detectorId: args.draft.detectorId,
    engines: args.draft.engines,
    confidenceScore: Number((args.draft.confidence / 100).toFixed(3)),
    attackPathEdges: args.attackPathEdges,
    ...(keepFalsePositive ? { regressedAt: new Date().toISOString() } : {}),
  } as Prisma.InputJsonValue;

  const payload = {
    title: args.draft.title.slice(0, 240),
    description: args.draft.description,
    severity: args.draft.severity,
    confidence: args.draft.confidence,
    cweIds: args.draft.cweIds,
    swcIds: args.draft.swcIds,
    owaspCategories: args.draft.owaspCategories,
    location: args.draft.location as unknown as Prisma.InputJsonValue,
    impact: args.draft.impact,
    recommendation: args.draft.recommendation,
    references: args.draft.references,
    evidence,
    falsePositiveProbability: args.draft.falsePositiveProbability,
    exploitability: args.draft.exploitability,
    impactScore: args.draft.impactScore,
    assetCriticality: args.draft.assetCriticality,
    priorityScore: args.draft.priorityScore,
    ownerAction: args.draft.ownerAction,
    patchSnippet: args.draft.patchSnippet,
    clusterKey: args.draft.clusterKey,
    complianceMappings: (args.draft.complianceMappings ?? []) as Prisma.InputJsonValue,
    engine,
    detectorId: args.draft.detectorId.slice(0, 120),
    detectorVersion: DETECTOR_VERSION,
    fingerprint,
    chainId,
    selector,
    functionName,
    lastSeenScanId: args.scanId,
    updatedBy: args.actorUserId,
  };

  if (action === "insert" || !existing) {
    const row = await tx.finding.create({
      data: {
        tenantId: args.tenantId,
        projectId: args.projectId,
        assetId: args.draft.assetId,
        scanId: args.scanId,
        firstSeenScanId: args.scanId,
        consensusCount: 1,
        enginesAgreeing,
        status,
        createdBy: args.actorUserId,
        ...payload,
      },
    });
    return { id: row.id, action: "insert", fingerprint, detectorId: args.draft.detectorId, severity: args.draft.severity, confidence: args.draft.confidence, location: args.draft.location };
  }

  const mergedEngines = Array.from(new Set([...(existing.enginesAgreeing ?? []), ...enginesAgreeing]));
  const row = await tx.finding.update({
    where: { id: existing.id },
    data: {
      ...payload,
      consensusCount: existing.consensusCount + 1,
      enginesAgreeing: mergedEngines,
      status,
    },
  });
  if (action === "regress" || action === "fp_regress") {
    await tx.auditEvent.create({
      data: {
        tenantId: args.tenantId,
        actorUserId: args.actorUserId,
        action: "finding.regressed",
        entityType: "finding",
        entityId: row.id,
        metadata: { fingerprint, scanId: args.scanId, previousStatus: existing.status },
      },
    });
  }
  return { id: row.id, action, fingerprint, detectorId: args.draft.detectorId, severity: args.draft.severity, confidence: args.draft.confidence, location: args.draft.location };
}
