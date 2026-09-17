import { Injectable, Logger } from "@nestjs/common";
import {
  AppError,
  apiAssetConfigSchema,
  contractAssetConfigSchema,
  infrastructureAssetConfigSchema,
  repositoryAssetConfigSchema,
  rpcUrlForChain,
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
import { upsertFindingDraft } from "./finding-ingest";
import {
  SCAN_HEARTBEAT_MS,
  SCAN_LEASE_MS,
  claimNextScan,
  claimScanById,
  decideScanFailureStatus,
  runClaimedDrain,
  workerId,
} from "./scan-lease";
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
  private readonly owner = workerId();

  constructor(
    private readonly prisma: PrismaService,
    private readonly blockchain: BlockchainEngine,
    private readonly traditional: TraditionalEngine,
  ) {}

  /**
   * Claim the highest-priority queued (or expired-lease) scan via
   * `FOR UPDATE SKIP LOCKED`, then execute that id.
   */
  async drainOnce(): Promise<boolean> {
    const depth = await this.prisma.scan.count({
      where: {
        OR: [{ status: "queued" }, { status: "running", leaseUntil: { lt: new Date() } }],
      },
    });
    setQueueDepth(depth);
    return runClaimedDrain(
      () => claimNextScan(this.prisma, this.owner),
      (claimed) => this.execute(claimed.tenantId, claimed.id, claimed.createdBy, { alreadyLeased: true }),
    );
  }

  async execute(
    tenantId: string,
    scanId: string,
    actorUserId: string | null,
    opts: { alreadyLeased?: boolean } = {},
  ): Promise<void> {
    if (!opts.alreadyLeased) {
      const claimed = await claimScanById(this.prisma, this.owner, scanId);
      if (!claimed) return;
    }
    const scan = await this.prisma.withTenant(tenantId, (tx) =>
      tx.scan.findFirst({ where: { id: scanId, tenantId }, include: { project: true, tenant: true } }),
    );
    if (!scan) return;
    if (scan.engine !== "blockchain" && scan.engine !== "traditional" && scan.engine !== "orchestrated") {
      return;
    }
    if (scan.status !== "running") return;

    const started = Date.now();
    observeQueueWait((started - scan.createdAt.getTime()) / 1000);

    await this.prisma.withTenant(tenantId, async (tx) => {
      const existingRun = await tx.workflowRun.findFirst({
        where: { tenantId, scanId },
        orderBy: { createdAt: "desc" },
      });
      if (existingRun) {
        await tx.workflowRun.update({
          where: { id: existingRun.id },
          data: { status: "running", errorMessage: null, startedAt: existingRun.startedAt ?? new Date() },
        });
      } else {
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
      }
      if (scan.attempts <= 1) {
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
      }
    });

    const heartbeat = setInterval(() => {
      void this.heartbeat(tenantId, scanId);
    }, SCAN_HEARTBEAT_MS);
    heartbeat.unref();
    workersActive.inc();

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
      const nextStatus = decideScanFailureStatus(scan.attempts);
      await this.prisma.withTenant(tenantId, async (tx) => {
        await tx.scan.update({
          where: { id: scanId },
          data: {
            status: nextStatus,
            errorMessage: message.slice(0, 2000),
            errorCode: nextStatus === "failed" ? "scan_failed" : "scan_retry",
            completedAt: nextStatus === "failed" ? new Date() : null,
            leaseOwner: null,
            leaseUntil: null,
            updatedBy: actorUserId,
          },
        });
        await tx.workflowRun.updateMany({
          where: { tenantId, scanId },
          data: {
            status: nextStatus === "failed" ? "failed" : "queued",
            errorMessage: message.slice(0, 2000),
            completedAt: nextStatus === "failed" ? new Date() : null,
          },
        });
        await tx.auditEvent.create({
          data: {
            tenantId,
            actorUserId,
            action: "scan.fail",
            entityType: "scan",
            entityId: scanId,
            metadata: { message: message.slice(0, 500), attempts: scan.attempts, nextStatus },
          },
        });
      });
    } finally {
      clearInterval(heartbeat);
      workersActive.dec();
    }
  }

  private async heartbeat(tenantId: string, scanId: string): Promise<void> {
    const until = new Date(Date.now() + SCAN_LEASE_MS);
    await this.prisma.withTenant(tenantId, (tx) =>
      tx.scan.updateMany({
        where: { id: scanId, tenantId, leaseOwner: this.owner, status: "running" },
        data: { heartbeatAt: new Date(), leaseUntil: until },
      }),
    );
  }

  private async runBlockchain(asset: Asset): Promise<EngineJobResult> {
    const parsed = contractAssetConfigSchema.safeParse(asset.config);
    if (!parsed.success) {
      throw new AppError("validation_error", `invalid contract config for asset ${asset.id}`);
    }
    const input = inputFromContractConfig(asset.name, parsed.data, {
      rpcUrl: rpcUrlForChain(parsed.data.chainId, process.env.OMNIVIGIL_RPC_ALLOWLIST),
    });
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
