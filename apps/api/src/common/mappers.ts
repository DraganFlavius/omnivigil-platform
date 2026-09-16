import type {
  Alert,
  Asset,
  AttackPath,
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
    config: row.config,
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
    errorMessage: row.errorMessage,
    startedAt: row.startedAt,
    completedAt: row.completedAt,
    trigger: row.trigger,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
    createdBy: row.createdBy,
    updatedBy: row.updatedBy,
  };
}

export function toFinding(row: FindingRow): Finding {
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
    cweIds: row.cweIds,
    swcIds: row.swcIds,
    owaspCategories: row.owaspCategories,
    location: row.location as unknown as Finding["location"],
    impact: row.impact,
    recommendation: row.recommendation,
    references: row.references,
    evidence: row.evidence as unknown as Finding["evidence"],
    falsePositiveProbability: row.falsePositiveProbability,
    status: row.status,
    exploitability: row.exploitability,
    impactScore: row.impactScore,
    assetCriticality: row.assetCriticality,
    priorityScore: row.priorityScore,
    ownerAction: row.ownerAction,
    patchSnippet: row.patchSnippet,
    clusterKey: row.clusterKey,
    complianceMappings: Array.isArray(row.complianceMappings)
      ? (row.complianceMappings as unknown as Finding["complianceMappings"])
      : [],
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
    createdBy: row.createdBy,
    updatedBy: row.updatedBy,
  };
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
