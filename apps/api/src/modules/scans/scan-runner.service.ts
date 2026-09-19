import { Injectable, Logger } from "@nestjs/common";
import {
  AppError,
  contractAssetConfigSchema,
  type Asset,
} from "@omnivigil/core";
import { runWorkflow, deliverAlert, type EngineDraft, type EngineJobResult } from "@omnivigil/orchestrator";
import { aggregatePriors } from "@omnivigil/feedback";
import type { Prisma } from "@prisma/client";
import { PrismaService } from "../../prisma/prisma.service";
import { DestinationDispatchService } from "../destinations/destination-dispatch.service";
import { persistWorkflowOutput } from "./scan-persist";
import { runAssetInEngineChild } from "./engine-child-run";
import { fetchVerifiedContractBytecode } from "./contract-rpc-fetch";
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
import { classifyScanFailure } from "./scan-errors";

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

@Injectable()
export class ScanRunnerService {
  private readonly log = new Logger(ScanRunnerService.name);
  private readonly owner = workerId();

  constructor(
    private readonly prisma: PrismaService,
    private readonly destinations: DestinationDispatchService,
  ) {}

  /**
   * Claim the highest-priority queued (or expired-lease) scan via
   * `FOR UPDATE SKIP LOCKED`, then execute that id.
   */
  async drainOnce(): Promise<boolean> {
    try {
      const depth = await this.prisma.scan.count({
        where: {
          OR: [{ status: "queued" }, { status: "running", leaseUntil: { lt: new Date() } }],
        },
      });
      setQueueDepth(depth);
    } catch {
      setQueueDepth(0);
    }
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
        scanBlockchain: (asset) => this.runBlockchain(tenantId, scanId, asset),
        scanTraditional: (asset) => this.runTraditional(tenantId, scanId, asset, related),
      });

      const persisted = await persistWorkflowOutput(this.prisma, {
        tenantId,
        scanId,
        projectId: scan.projectId,
        projectName: scan.project.name,
        tenantName: scan.tenant.name,
        actorUserId,
        output,
      });
      for (const finding of output.findings) {
        recordFinding(finding.severity, finding.engine);
      }
      for (const agent of output.observability.agents) {
        recordAiAgent(agent.name, agent.tokens, agent.durationSec);
      }
      observeScan(scan.engine, "succeeded", (Date.now() - started) / 1000);
      await this.destinations.dispatchAfterScan({
        tenantId,
        projectId: scan.projectId,
        scanId,
        tenantName: scan.tenant.name,
        projectName: scan.project.name,
        actorUserId,
        newFindings: persisted.newFindings,
        regressedFindings: persisted.regressedFindings,
        sarifReportId: persisted.sarifReportId,
      });
      await this.dispatchAlerts(tenantId, persisted.alerts);
    } catch (error) {
      observeScan(scan.engine, "failed", (Date.now() - started) / 1000);
      const classified = classifyScanFailure(error);
      this.log.warn(`scan ${scanId} failed: ${classified.errorCode}`);
      const nextStatus = decideScanFailureStatus(scan.attempts);
      await this.prisma.withTenant(tenantId, async (tx) => {
        await tx.scan.update({
          where: { id: scanId },
          data: {
            status: nextStatus,
            errorMessage: classified.errorMessage,
            errorCode: nextStatus === "failed" ? classified.errorCode : "scan_retry",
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
            errorMessage: classified.errorMessage,
            completedAt: nextStatus === "failed" ? new Date() : null,
          },
        });
        await tx.auditEvent.create({
          data: {
            tenantId,
            actorUserId,
            action: "scan.failed",
            entityType: "scan",
            entityId: scanId,
            metadata: {
              errorCode: classified.errorCode,
              message: classified.errorMessage,
              attempts: scan.attempts,
              nextStatus,
            },
          },
        });
      });
      if (nextStatus === "failed") {
        await this.destinations.dispatchAfterScan({
          tenantId,
          projectId: scan.projectId,
          scanId,
          tenantName: scan.tenant.name,
          projectName: scan.project.name,
          actorUserId,
          newFindings: [],
          regressedFindings: [],
        });
      }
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

  private async runBlockchain(
    tenantId: string,
    scanId: string,
    asset: Asset,
  ): Promise<EngineJobResult> {
    const parsed = contractAssetConfigSchema.safeParse(asset.config);
    if (!parsed.success) {
      throw new AppError("validation_error", `invalid contract config for asset ${asset.id}`);
    }
    const materials = await fetchVerifiedContractBytecode({
      ownershipStatus: asset.ownershipStatus,
      config: parsed.data,
      allowlistRaw: process.env.OMNIVIGIL_RPC_ALLOWLIST,
    });
    const bytecode = materials.bytecode;
    const hasSources = Boolean(parsed.data.sources && Object.keys(parsed.data.sources).length > 0);
    if (!hasSources && !bytecode && !parsed.data.sourceLocator) {
      throw new AppError(
        "validation_error",
        "contract asset needs sources, bytecode, or an allowlisted RPC for a blockchain scan",
        { scanErrorCode: "scan_no_sources" },
      );
    }
    const configForChild = bytecode ? { ...parsed.data, bytecode } : parsed.data;
    const assetForChild = { ...asset, config: configForChild } as Asset;
    // Never pass rpcUrl into the child (v1 = eth_getCode in the worker only).
    return runAssetInEngineChild({
      tenantId,
      scanId,
      engine: "blockchain",
      asset: assetForChild,
      rpcUrl: null,
      bytecodeHash: materials.bytecodeHash ?? null,
    });
  }

  private async runTraditional(
    tenantId: string,
    scanId: string,
    asset: Asset,
    related: Awaited<ReturnType<ScanRunnerService["loadCrossDomain"]>>,
  ): Promise<EngineJobResult> {
    return runAssetInEngineChild({
      tenantId,
      scanId,
      engine: "traditional",
      asset,
      relatedContracts: related.relatedContracts,
      relatedBlockchainFindings: related.relatedBlockchainFindings,
    });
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
