import type {
  Alert,
  Asset,
  AttackPath,
  AttackPathEdge,
  AuditEvent,
  AuthenticatedPrincipal,
  Finding,
  NotificationChannel,
  Project,
  Report,
  Scan,
  Tenant,
  User,
  WorkflowRun,
} from "@omnivigil/core";
import { readConfidenceScore } from "@omnivigil/core";
import type {
  Alert as AlertRow,
  Asset as AssetRow,
  AttackPath as AttackPathRow,
  AuditEvent as AuditEventRow,
  Finding as FindingRow,
  NotificationChannel as NotificationChannelRow,
  Project as ProjectRow,
  Report as ReportRow,
  Scan as ScanRow,
  Tenant as TenantRow,
  User as UserRow,
  WorkflowRun as WorkflowRunRow,
} from "@prisma/client";

export function toTenant(row: TenantRow): Tenant {
  return {
    id: row.id,
    name: row.name,
    slug: row.slug,
    status: row.status,
    retentionDays: row.retentionDays,
    ssoConfig: (row.ssoConfig as Tenant["ssoConfig"]) ?? null,
    pilotEndsAt: row.pilotEndsAt ?? null,
    suspendedAt: row.suspendedAt ?? null,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
    createdBy: row.createdBy,
    updatedBy: row.updatedBy,
    deletedAt: row.deletedAt,
  };
}

export function toUser(row: UserRow): User {
  return {
    id: row.id,
    tenantId: row.tenantId,
    email: row.email,
    name: row.name,
    role: row.role,
    status: row.status,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
    createdBy: row.createdBy,
    updatedBy: row.updatedBy,
    deletedAt: row.deletedAt,
  };
}

export function toPrincipal(
  row: Pick<UserRow, "id" | "tenantId" | "email" | "name" | "role">,
  authMethod: AuthenticatedPrincipal["authMethod"],
): AuthenticatedPrincipal {
  return {
    userId: row.id,
    tenantId: row.tenantId,
    email: row.email,
    name: row.name,
    role: row.role,
    authMethod,
  };
}

export function toProject(row: ProjectRow): Project {
  return {
    id: row.id,
    tenantId: row.tenantId,
    name: row.name,
    description: row.description,
    status: row.status,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
    createdBy: row.createdBy,
    updatedBy: row.updatedBy,
    deletedAt: row.deletedAt,
  };
}

export function toAsset(row: AssetRow): Asset {
  return {
    id: row.id,
    tenantId: row.tenantId,
    projectId: row.projectId,
    name: row.name,
    description: row.description,
    type: row.type,
    chainId: row.chainId,
    address: row.address,
    config: row.config,
    ownershipStatus: row.ownershipStatus,
    ownershipMethod: row.ownershipMethod,
    ownershipVerifiedAt: row.ownershipVerifiedAt,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
    createdBy: row.createdBy,
    updatedBy: row.updatedBy,
    deletedAt: row.deletedAt,
  } as unknown as Asset;
}

export function toScan(row: ScanRow): Scan {
  return {
    id: row.id,
    tenantId: row.tenantId,
    projectId: row.projectId,
    assetId: row.assetId,
    engine: row.engine,
    status: row.status,
    profile: row.profile,
    progress: row.progress,
    heartbeatAt: row.heartbeatAt,
    errorCode: row.errorCode,
    errorMessage: row.errorMessage,
    leaseOwner: row.leaseOwner,
    leaseUntil: row.leaseUntil,
    attempts: row.attempts,
    startedAt: row.startedAt,
    completedAt: row.completedAt,
    trigger: row.trigger,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
    createdBy: row.createdBy,
    updatedBy: row.updatedBy,
  };
}

export function toFinding(
  row: FindingRow & { asset?: { id: string; name: string; type: Asset["type"] } | null },
  extras?: { attackPathEdges?: AttackPathEdge[] },
): Finding {
  const evidence = row.evidence as unknown as Finding["evidence"];
  return {
    id: row.id,
    tenantId: row.tenantId,
    projectId: row.projectId,
    assetId: row.assetId,
    scanId: row.scanId,
    title: row.title,
    description: row.description,
    severity: row.severity,
    confidence: row.confidence,
    confidenceScore: readConfidenceScore(row.confidence, evidence),
    cweIds: row.cweIds,
    swcIds: row.swcIds,
    owaspCategories: row.owaspCategories,
    location: row.location as unknown as Finding["location"],
    impact: row.impact,
    recommendation: row.recommendation,
    references: row.references,
    evidence,
    falsePositiveProbability: row.falsePositiveProbability,
    status: row.status,
    ackedAt: row.ackedAt,
    ackedBy: row.ackedBy,
    statusReason: row.statusReason,
    statusChangedAt: row.statusChangedAt,
    statusChangedBy: row.statusChangedBy,
    exploitability: row.exploitability,
    impactScore: row.impactScore,
    assetCriticality: row.assetCriticality,
    priorityScore: row.priorityScore,
    ownerAction: row.ownerAction,
    patchSnippet: row.patchSnippet,
    attackPathEdges: mergeAttackPathEdges(edgesFromEvidence(evidence), extras?.attackPathEdges ?? []),
    ...(row.asset
      ? { asset: { id: row.asset.id, name: row.asset.name, type: row.asset.type } }
      : {}),
    clusterKey: row.clusterKey,
    complianceMappings: Array.isArray(row.complianceMappings)
      ? (row.complianceMappings as unknown as Finding["complianceMappings"])
      : [],
    engine: row.engine,
    detectorId: row.detectorId,
    detectorVersion: row.detectorVersion,
    fingerprint: row.fingerprint,
    chainId: row.chainId,
    selector: row.selector,
    functionName: row.functionName,
    firstSeenScanId: row.firstSeenScanId,
    lastSeenScanId: row.lastSeenScanId,
    consensusCount: row.consensusCount,
    enginesAgreeing: row.enginesAgreeing,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
    createdBy: row.createdBy,
    updatedBy: row.updatedBy,
  };
}

function isAttackPathEdge(value: unknown): value is AttackPathEdge {
  if (!value || typeof value !== "object") return false;
  const record = value as Record<string, unknown>;
  return typeof record.from === "string" && typeof record.to === "string";
}

function edgesFromEvidence(evidence: Finding["evidence"]): AttackPathEdge[] {
  const raw = evidence.attackPathEdges;
  if (!Array.isArray(raw)) return [];
  return raw.filter(isAttackPathEdge).map((edge) => ({
    from: edge.from,
    to: edge.to,
    ...(typeof edge.label === "string" ? { label: edge.label } : {}),
  }));
}

function mergeAttackPathEdges(...lists: AttackPathEdge[][]): AttackPathEdge[] {
  const seen = new Set<string>();
  const out: AttackPathEdge[] = [];
  for (const list of lists) {
    for (const edge of list) {
      const key = `${edge.from}\0${edge.to}\0${edge.label ?? ""}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(edge);
    }
  }
  return out;
}

export function toAttackPath(row: AttackPathRow): AttackPath {
  return {
    id: row.id,
    tenantId: row.tenantId,
    projectId: row.projectId,
    title: row.title,
    description: row.description,
    severity: row.severity,
    findingIds: row.findingIds,
    nodes: row.nodes as unknown as AttackPath["nodes"],
    edges: row.edges as unknown as AttackPath["edges"],
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
    createdBy: row.createdBy,
    updatedBy: row.updatedBy,
  };
}

export function toReport(row: ReportRow): Report {
  return {
    id: row.id,
    tenantId: row.tenantId,
    projectId: row.projectId,
    scanId: row.scanId,
    title: row.title,
    summary: row.summary,
    status: row.status,
    format: row.format,
    storageUri: row.storageUri,
    body: row.body,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
    createdBy: row.createdBy,
    updatedBy: row.updatedBy,
    deletedAt: row.deletedAt,
  };
}

export function toWorkflowRun(row: WorkflowRunRow): WorkflowRun {
  return {
    id: row.id,
    tenantId: row.tenantId,
    projectId: row.projectId,
    scanId: row.scanId,
    trigger: row.trigger,
    status: row.status === "cancelled" ? "failed" : row.status,
    stages: row.stages as WorkflowRun["stages"],
    errorMessage: row.errorMessage,
    startedAt: row.startedAt,
    completedAt: row.completedAt,
    createdAt: row.createdAt,
    createdBy: row.createdBy,
  };
}

export function toAuditEvent(row: AuditEventRow): AuditEvent {
  return {
    id: row.id,
    tenantId: row.tenantId,
    actorUserId: row.actorUserId,
    action: row.action,
    entityType: row.entityType,
    entityId: row.entityId,
    metadata: (row.metadata as Record<string, unknown>) ?? {},
    createdAt: row.createdAt,
  };
}

export function toNotificationChannel(row: NotificationChannelRow): NotificationChannel {
  return {
    id: row.id,
    tenantId: row.tenantId,
    name: row.name,
    channel: row.channel,
    targetUrl: row.targetUrl,
    enabled: row.enabled,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
    createdBy: row.createdBy,
    updatedBy: row.updatedBy,
  };
}

export function toAlert(row: AlertRow): Alert {
  return {
    id: row.id,
    tenantId: row.tenantId,
    channelId: row.channelId,
    channel: row.channel,
    title: row.title,
    body: row.body,
    severity: row.severity,
    delivered: row.delivered,
    errorMessage: row.errorMessage,
    createdAt: row.createdAt,
  };
}
