import { Injectable, Logger } from "@nestjs/common";
import {
  AppError,
  apiAssetConfigSchema,
  contractAssetConfigSchema,
  infrastructureAssetConfigSchema,
  repositoryAssetConfigSchema,
  webAppAssetConfigSchema,
  type Asset,
} from "@omnivigil/core";
import {
  BlockchainEngine,
  inputFromContractConfig,
  type EngineFindingDraft as ChainDraft,
  type EngineAttackPath as ChainPath,
} from "@omnivigil/blockchain-engine";
import {
  TraditionalEngine,
  inputFromApi,
  inputFromInfrastructure,
  inputFromRepository,
  inputFromWebApp,
  type EngineFindingDraft as TraditionalDraft,
  type EngineAttackPath as TraditionalPath,
} from "@omnivigil/traditional-engine";
import {
  buildFindingAlert,
  deliverAlert,
  runWorkflow,
  type EngineDraft,
  type EngineJobResult,
  type EnginePathDraft,
} from "@omnivigil/orchestrator";
import { aggregatePriors } from "@omnivigil/feedback";
import type { Prisma } from "@prisma/client";
import { PrismaService } from "../../prisma/prisma.service";
import {
  observeQueueWait,
  observeScan,
  recordAiAgent,
  recordFinding,
  setQueueDepth,
  workersActive,
} from "../../observability/metrics";

const TRADITIONAL_TYPES = new Set(["web_app", "api", "repository", "infrastructure"]);

export function pickContractAssets(
  engine: "blockchain" | "traditional" | "orchestrated",
  assets: Asset[],
  assetId: string | null,
): Asset[] {
  if (engine !== "blockchain" && engine !== "orchestrated") return [];
  const scoped = assetId ? assets.filter((a) => a.id === assetId) : assets;
  return scoped.filter((a) => a.type === "contract");
}

export function pickTraditionalAssets(
  engine: "blockchain" | "traditional" | "orchestrated",
  assets: Asset[],
  assetId: string | null,
): Asset[] {
  if (engine !== "traditional" && engine !== "orchestrated") return [];
  const scoped = assetId ? assets.filter((a) => a.id === assetId) : assets;
  return scoped.filter((a) => TRADITIONAL_TYPES.has(a.type));
}

function asAssets(rows: Array<{ config: Prisma.JsonValue } & Record<string, unknown>>): Asset[] {
  return rows.map((row) => ({ ...row, config: row.config }) as unknown as Asset);
}

function toDraft(finding: ChainDraft | TraditionalDraft): EngineDraft {
  return {
    detectorId: finding.detectorId,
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
    evidence: { ...finding.evidence, detectorId: finding.detectorId },
    falsePositiveProbability: finding.falsePositiveProbability,
    engines: finding.engines,
  };
}

function toPath(path: ChainPath | TraditionalPath): EnginePathDraft {
  return {
    title: path.title,
    description: path.description,
    severity: path.severity,
    detectorIds: path.detectorIds,
    nodes: path.nodes,
    edges: path.edges,
  };
}

@Injectable()
export class ScanRunnerService {
  private readonly log = new Logger(ScanRunnerService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly blockchain: BlockchainEngine,
    private readonly traditional: TraditionalEngine,
  ) {}

  /**
   * Claim the highest-priority queued scan and execute it.
   * Safe for multiple workers: execute() no-ops if another replica already moved status.
   */
  async drainOnce(): Promise<boolean> {
    const depth = await this.prisma.scan.count({ where: { status: "queued" } });
    setQueueDepth(depth);
    const queued = await this.prisma.scan.findFirst({
      where: { status: "queued" },
      orderBy: [{ priorityWeight: "desc" }, { createdAt: "asc" }],
      select: { id: true, tenantId: true, createdBy: true },
    });
    if (!queued) return false;
    await this.execute(queued.tenantId, queued.id, queued.createdBy);
    return true;
  }

  async execute(tenantId: string, scanId: string, actorUserId: string | null): Promise<void> {
    const scan = await this.prisma.withTenant(tenantId, (tx) =>
      tx.scan.findFirst({ where: { id: scanId, tenantId }, include: { project: true, tenant: true } }),
    );
    if (!scan) return;
    if (scan.engine !== "blockchain" && scan.engine !== "traditional" && scan.engine !== "orchestrated") {
      return;
    }
    if (scan.status !== "queued") return;

    workersActive.inc();
    const started = Date.now();
    observeQueueWait((started - scan.createdAt.getTime()) / 1000);

    await this.prisma.withTenant(tenantId, async (tx) => {
      await tx.scan.update({
        where: { id: scanId },
        data: { status: "running", startedAt: new Date(), updatedBy: actorUserId },
      });
      await tx.workflowRun.create({
        data: {
          tenantId,
          projectId: scan.projectId,
          scanId,
          trigger: scan.trigger,
          status: "running",
          stages: {},
          startedAt: new Date(),
          createdBy: actorUserId,
        },
      });
      await tx.auditEvent.create({
        data: {
          tenantId,
          actorUserId,
          action: "scan.create",
          entityType: "scan",
          entityId: scanId,
          metadata: { engine: scan.engine, trigger: scan.trigger },
        },
      });
    });

    try {
      const rows = await this.prisma.withTenant(tenantId, (tx) =>
        tx.asset.findMany({
          where: {
            tenantId,
            projectId: scan.projectId,
            deletedAt: null,
            ...(scan.assetId ? { id: scan.assetId } : {}),
          },
        }),
      );
      const assets = asAssets(rows);
      const related = await this.loadCrossDomain(tenantId, scan.projectId);
      const priors = await this.loadPriors(tenantId);

      const output = await runWorkflow({
        tenantName: scan.tenant.name,
        projectName: scan.project.name,
        engine: scan.engine,
        trigger: scan.trigger,
        assets,
        workerConcurrency: Number(process.env.OMNIVIGIL_WORKER_CONCURRENCY ?? 4),
        detectorPriors: priors,
        scanBlockchain: (asset) => this.runBlockchain(asset),
        scanTraditional: (asset) => this.runTraditional(asset, related),
      });

      const pendingAlerts = await this.persist(
        tenantId,
        scanId,
        scan.projectId,
        scan.project.name,
        actorUserId,
        output,
      );
      for (const finding of output.findings) {
        recordFinding(finding.severity, finding.engine);
      }
      for (const agent of output.observability.agents) {
        recordAiAgent(agent.name, agent.tokens, agent.durationSec);
      }
      observeScan(scan.engine, "succeeded", (Date.now() - started) / 1000);
      await this.dispatchAlerts(tenantId, pendingAlerts);
    } catch (error) {
      observeScan(scan.engine, "failed", (Date.now() - started) / 1000);
      const message = error instanceof Error ? error.message : String(error);
      this.log.warn(`scan ${scanId} failed: ${message}`);
      await this.prisma.withTenant(tenantId, async (tx) => {
        await tx.scan.update({
          where: { id: scanId },
          data: {
            status: "failed",
            errorMessage: message.slice(0, 2000),
            completedAt: new Date(),
            updatedBy: actorUserId,
          },
        });
        await tx.workflowRun.updateMany({
          where: { tenantId, scanId },
          data: { status: "failed", errorMessage: message.slice(0, 2000), completedAt: new Date() },
        });
        await tx.auditEvent.create({
          data: {
            tenantId,
            actorUserId,
            action: "scan.fail",
            entityType: "scan",
            entityId: scanId,
            metadata: { message: message.slice(0, 500) },
          },
        });
      });
    } finally {
      workersActive.dec();
    }
  }

  private async runBlockchain(asset: Asset): Promise<EngineJobResult> {
    const parsed = contractAssetConfigSchema.safeParse(asset.config);
    if (!parsed.success) {
      throw new AppError("validation_error", `invalid contract config for asset ${asset.id}`);
    }
    const input = inputFromContractConfig(asset.name, parsed.data);
    if (
      (!input.sources || input.sources.length === 0) &&
      !input.bytecode &&
      !input.rpcUrl &&
      !parsed.data.sourceLocator
    ) {
      throw new AppError(
        "validation_error",
        "contract asset needs sources, bytecode, or rpcUrl for a blockchain scan",
      );
    }
    const result = await this.blockchain.scan(input);
    return {
      engine: "blockchain",
      asset,
      findings: result.findings.map(toDraft),
      attackPaths: result.attackPaths.map(toPath),
    };
  }

  private async runTraditional(
    asset: Asset,
    related: Awaited<ReturnType<ScanRunnerService["loadCrossDomain"]>>,
  ): Promise<EngineJobResult> {
    const result = await this.traditional.scan({ ...this.toTraditionalInput(asset), ...related });
    return {
      engine: "traditional",
      asset,
      findings: result.findings.map(toDraft),
      attackPaths: result.attackPaths.map(toPath),
    };
  }

  private toTraditionalInput(asset: Asset) {
    if (asset.type === "web_app") {
      const parsed = webAppAssetConfigSchema.safeParse(asset.config);
      if (!parsed.success) throw new AppError("validation_error", `invalid web_app config for asset ${asset.id}`);
      return inputFromWebApp(asset.name, parsed.data);
    }
    if (asset.type === "api") {
      const parsed = apiAssetConfigSchema.safeParse(asset.config);
      if (!parsed.success) throw new AppError("validation_error", `invalid api config for asset ${asset.id}`);
      return inputFromApi(asset.name, parsed.data);
    }
    if (asset.type === "repository") {
      const parsed = repositoryAssetConfigSchema.safeParse(asset.config);
      if (!parsed.success) throw new AppError("validation_error", `invalid repository config for asset ${asset.id}`);
      return inputFromRepository(asset.name, parsed.data);
    }
    if (asset.type === "infrastructure") {
      const parsed = infrastructureAssetConfigSchema.safeParse(asset.config);
      if (!parsed.success) {
        throw new AppError("validation_error", `invalid infrastructure config for asset ${asset.id}`);
      }
      return inputFromInfrastructure(asset.name, parsed.data);
    }
    throw new AppError("validation_error", "unsupported asset type for traditional engine");
  }

  private async loadCrossDomain(tenantId: string, projectId: string) {
    const [contracts, findings] = await this.prisma.withTenant(tenantId, async (tx) => {
      const contractRows = await tx.asset.findMany({
        where: { tenantId, projectId, type: "contract", deletedAt: null },
        take: 25,
      });
      const chainFindings = await tx.finding.findMany({
        where: { tenantId, projectId, scan: { engine: "blockchain" } },
        orderBy: { createdAt: "desc" },
        take: 40,
        include: { asset: { select: { name: true } } },
      });
      return [contractRows, chainFindings] as const;
    });
    const relatedContracts = contracts.flatMap((row) => {
      const parsed = contractAssetConfigSchema.safeParse(row.config);
      if (!parsed.success) return [];
      return [{ name: row.name, address: parsed.data.address, chainId: parsed.data.chainId }];
    });
    const relatedBlockchainFindings = findings.map((row) => {
      const evidence = row.evidence as Record<string, unknown> | null;
      return {
        title: row.title,
        severity: row.severity,
        detectorId: typeof evidence?.detectorId === "string" ? evidence.detectorId : undefined,
        assetName: row.asset.name,
      };
    });
    return { relatedContracts, relatedBlockchainFindings };
  }

  private async loadPriors(tenantId: string) {
    const rows = await this.prisma.withTenant(tenantId, (tx) =>
      tx.findingFeedback.findMany({
        where: { tenantId },
        orderBy: { createdAt: "desc" },
        take: 400,
        select: { decision: true, trainingExample: true },
      }),
    );
    return aggregatePriors(
      rows.flatMap((row) => {
        const example = row.trainingExample as { detectorId?: string };
        if (!example.detectorId) return [];
        if (row.decision !== "confirm" && row.decision !== "false_positive" && row.decision !== "mitigated") {
          return [];
        }
        return [{ detectorId: example.detectorId, decision: row.decision }];
      }),
    );
  }

  private async persist(
    tenantId: string,
    scanId: string,
    projectId: string,
    projectName: string,
    actorUserId: string | null,
    output: Awaited<ReturnType<typeof runWorkflow>>,
  ): Promise<
    Array<{
      id: string;
      channel: "webhook" | "slack" | "pagerduty";
      targetUrl: string;
      title: string;
      body: string;
      severity: EngineDraft["severity"];
    }>
  > {
    return this.prisma.withTenant(tenantId, async (tx) => {
      const findingIdByDetector = new Map<string, string[]>();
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
        const row = await tx.finding.create({
          data: {
            tenantId,
            projectId,
            assetId: draft.assetId,
            scanId,
            title: draft.title.slice(0, 240),
            description: draft.description,
            severity: draft.severity,
            confidence: draft.confidence,
            cweIds: draft.cweIds,
            swcIds: draft.swcIds,
            owaspCategories: draft.owaspCategories,
            location: draft.location as unknown as Prisma.InputJsonValue,
            impact: draft.impact,
            recommendation: draft.recommendation,
            references: draft.references,
            evidence: {
              ...draft.evidence,
              detectorId: draft.detectorId,
              engines: draft.engines,
              confidenceScore: Number((draft.confidence / 100).toFixed(3)),
              attackPathEdges,
            } as Prisma.InputJsonValue,
            falsePositiveProbability: draft.falsePositiveProbability,
            exploitability: draft.exploitability,
            impactScore: draft.impactScore,
            assetCriticality: draft.assetCriticality,
            priorityScore: draft.priorityScore,
            ownerAction: draft.ownerAction,
            patchSnippet: draft.patchSnippet,
            clusterKey: draft.clusterKey,
            complianceMappings: (draft.complianceMappings ?? []) as unknown as Prisma.InputJsonValue,
            status: draft.falsePositiveProbability >= 80 ? "false_positive" : "open",
            createdBy: actorUserId,
            updatedBy: actorUserId,
          },
        });
        const list = findingIdByDetector.get(draft.detectorId) ?? [];
        list.push(row.id);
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
      await tx.scan.update({
        where: { id: scanId },
        data: { status: "completed", completedAt: new Date(), errorMessage: null, updatedBy: actorUserId },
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
          action: "scan.complete",
          entityType: "scan",
          entityId: scanId,
          metadata: { findings: output.findings.length, paths: output.attackPaths.length },
        },
      });
      const channels = await tx.notificationChannel.findMany({ where: { tenantId, enabled: true }, take: 10 });
      const hot = output.findings.filter((f) => f.severity === "critical" || f.priorityScore >= 80);
      const pending: Array<{
        id: string;
        channel: "webhook" | "slack" | "pagerduty";
        targetUrl: string;
        title: string;
        body: string;
        severity: EngineDraft["severity"];
      }> = [];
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
      return pending;
    });
  }

  private async dispatchAlerts(
    tenantId: string,
    pending: Array<{
      id: string;
      channel: "webhook" | "slack" | "pagerduty";
      targetUrl: string;
      title: string;
      body: string;
      severity: EngineDraft["severity"];
    }>,
  ): Promise<void> {
    for (const item of pending) {
      const result = await deliverAlert({
        channel: item.channel,
        targetUrl: item.targetUrl,
        title: item.title,
        body: item.body,
        severity: item.severity,
      });
      await this.prisma.withTenant(tenantId, (tx) =>
        tx.alert.update({
          where: { id: item.id },
          data: { delivered: result.delivered, errorMessage: result.errorMessage },
        }),
      );
    }
  }
}
