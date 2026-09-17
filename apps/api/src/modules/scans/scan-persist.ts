import {
  buildFindingAlert,
  redactWebhookFinding,
  type EngineDraft,
  type WebhookFinding,
  type WorkflowOutput,
} from "@omnivigil/orchestrator";
import type { Prisma } from "@prisma/client";
import { PrismaService } from "../../prisma/prisma.service";
import { buildReportInput, renderOwnerReport } from "../reports/report-compile";
import { upsertFindingDraft } from "./finding-ingest";

export type PendingAlert = {
  id: string;
  channel: "webhook" | "slack" | "pagerduty";
  targetUrl: string;
  title: string;
  body: string;
  severity: EngineDraft["severity"];
};

export type PersistResult = {
  alerts: PendingAlert[];
  newFindings: WebhookFinding[];
  regressedFindings: WebhookFinding[];
  sarifReportId: string | null;
};

/**
 * Tenant-scoped finding persistence. Worker is the only writer today.
 * Signature is HMAC-ingest ready: swap PrismaService for an authenticated ingest client later.
 */
export async function persistWorkflowOutput(
  prisma: PrismaService,
  args: {
    tenantId: string;
    scanId: string;
    projectId: string;
    projectName: string;
    tenantName: string;
    actorUserId: string | null;
    output: WorkflowOutput;
  },
): Promise<PersistResult> {
  const { tenantId, scanId, projectId, projectName, tenantName, actorUserId, output } = args;
  return prisma.withTenant(tenantId, async (tx) => {
    const findingIdByDetector = new Map<string, string[]>();
    const newFindings: WebhookFinding[] = [];
    const regressedFindings: WebhookFinding[] = [];
    const edgesByDetector = new Map<string, Array<{ from: string; to: string; label?: string }>>();
    for (const path of output.attackPaths) {
      for (const detectorId of path.detectorIds) {
        const list = edgesByDetector.get(detectorId) ?? [];
        list.push(...path.edges);
        edgesByDetector.set(detectorId, list);
      }
    }
    for (const draft of output.findings) {
      const attackPathEdges = edgesByDetector.get(draft.detectorId) ?? [];
      const assetRow = await tx.asset.findFirst({
        where: { id: draft.assetId, tenantId },
        select: { id: true, type: true, chainId: true, address: true },
      });
      const persisted = await upsertFindingDraft(tx, {
        tenantId,
        scanId,
        projectId,
        actorUserId,
        draft,
        asset: assetRow ?? { id: draft.assetId, type: "unknown", chainId: null, address: null },
        attackPathEdges,
      });
      const webhookFinding = redactWebhookFinding({
        fingerprint: persisted.fingerprint,
        detectorId: persisted.detectorId,
        severity: persisted.severity,
        confidence: persisted.confidence,
        location: persisted.location,
      });
      if (persisted.action === "insert") newFindings.push(webhookFinding);
      if (persisted.action === "regress" || persisted.action === "fp_regress") {
        regressedFindings.push(webhookFinding);
      }
      const list = findingIdByDetector.get(draft.detectorId) ?? [];
      list.push(persisted.id);
      findingIdByDetector.set(draft.detectorId, list);
    }
    for (const path of output.attackPaths) {
      const findingIds = path.detectorIds.flatMap((id) => findingIdByDetector.get(id) ?? []);
      await tx.attackPath.create({
        data: {
          tenantId,
          projectId,
          title: path.title.slice(0, 240),
          description: path.description,
          severity: path.severity,
          findingIds,
          nodes: path.nodes as unknown as Prisma.InputJsonValue,
          edges: path.edges as unknown as Prisma.InputJsonValue,
          createdBy: actorUserId,
          updatedBy: actorUserId,
        },
      });
    }
    const md = output.report;
    await tx.report.create({
      data: {
        tenantId,
        projectId,
        scanId,
        title: md.title.slice(0, 240),
        summary: md.summary,
        status: "final",
        format: "markdown",
        body: md.body,
        createdBy: actorUserId,
        updatedBy: actorUserId,
      },
    });
    const sarifReportId = await ensureSarifReport(tx, {
      tenantId,
      projectId,
      scanId,
      tenantName,
      projectName,
      actorUserId,
      findings: output.findings,
      attackPaths: output.attackPaths,
    });
    await tx.scan.update({
      where: { id: scanId },
      data: {
        status: "completed",
        completedAt: new Date(),
        errorMessage: null,
        errorCode: null,
        leaseOwner: null,
        leaseUntil: null,
        progress: 100,
        heartbeatAt: new Date(),
        updatedBy: actorUserId,
      },
    });
    await tx.workflowRun.updateMany({
      where: { tenantId, scanId },
      data: {
        status: "completed",
        stages: output.stages as Prisma.InputJsonValue,
        completedAt: new Date(),
        errorMessage: null,
      },
    });
    await tx.auditEvent.create({
      data: {
        tenantId,
        actorUserId,
        action: "scan.completed",
        entityType: "scan",
        entityId: scanId,
        metadata: { findings: output.findings.length, paths: output.attackPaths.length },
      },
    });
    const channels = await tx.notificationChannel.findMany({ where: { tenantId, enabled: true }, take: 10 });
    const hot = output.findings.filter((f) => f.severity === "critical" || f.priorityScore >= 80);
    const pending: PendingAlert[] = [];
    for (const channel of channels) {
      for (const finding of hot.slice(0, 5)) {
        const draft = buildFindingAlert({
          channel: channel.channel,
          targetUrl: channel.targetUrl,
          title: finding.title,
          severity: finding.severity,
          priorityScore: finding.priorityScore,
          projectName,
        });
        const row = await tx.alert.create({
          data: {
            tenantId,
            channelId: channel.id,
            channel: channel.channel,
            title: draft.title.slice(0, 240),
            body: draft.body.slice(0, 4000),
            severity: finding.severity,
            delivered: false,
          },
        });
        await tx.auditEvent.create({
          data: {
            tenantId,
            actorUserId,
            action: "alert.emit",
            entityType: "alert",
            entityId: row.id,
            metadata: { channel: channel.channel, severity: finding.severity },
          },
        });
        pending.push({
          id: row.id,
          channel: channel.channel,
          targetUrl: channel.targetUrl,
          title: draft.title,
          body: draft.body,
          severity: finding.severity,
        });
      }
    }
    return { alerts: pending, newFindings, regressedFindings, sarifReportId };
  });
}

export async function ensureSarifReport(
  tx: Prisma.TransactionClient,
  args: {
    tenantId: string;
    projectId: string;
    scanId: string;
    tenantName: string;
    projectName: string;
    actorUserId: string | null;
    findings: WorkflowOutput["findings"];
    attackPaths: WorkflowOutput["attackPaths"];
  },
): Promise<string> {
  const existing = await tx.report.findFirst({
    where: { tenantId: args.tenantId, scanId: args.scanId, format: "sarif", deletedAt: null },
    select: { id: true },
  });
  if (existing) return existing.id;
  const rendered = renderOwnerReport(
    buildReportInput({
      title: `OmniVigil SARIF — ${args.projectName}`,
      tenantName: args.tenantName,
      projectName: args.projectName,
      tenantId: args.tenantId,
      projectId: args.projectId,
      scanId: args.scanId,
      findings: args.findings,
      attackPaths: args.attackPaths,
    }),
    "sarif",
  );
  const row = await tx.report.create({
    data: {
      tenantId: args.tenantId,
      projectId: args.projectId,
      scanId: args.scanId,
      title: rendered.title.slice(0, 240),
      summary: rendered.summary,
      status: "final",
      format: "sarif",
      body: rendered.body,
      createdBy: args.actorUserId,
      updatedBy: args.actorUserId,
    },
  });
  return row.id;
}
