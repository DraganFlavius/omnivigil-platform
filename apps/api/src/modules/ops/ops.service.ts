import { Injectable, Logger, OnModuleDestroy, OnModuleInit } from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import { timingSafeEqual } from "node:crypto";
import {
  AppError,
  contractAssetConfigSchema,
  createGitWebhookSchema,
  createNotificationChannelSchema,
  createOnChainWatchSchema,
  rpcUrlForChain,
  type AuthenticatedPrincipal,
} from "@omnivigil/core";
import {
  bytecodeChanged,
  pollContract,
  shouldPurge,
  verifyHmacSha256,
  type ParsedGitEvent,
} from "@omnivigil/orchestrator";
import { decryptSecret, encryptSecret, generateWebhookSecret } from "../../common/crypto";
import { toAlert, toNotificationChannel } from "../../common/mappers";
import type { Env } from "../../config/env";
import { PrismaService } from "../../prisma/prisma.service";
import { ScansService } from "../scans/scans.service";

@Injectable()
export class OpsService implements OnModuleInit, OnModuleDestroy {
  private readonly log = new Logger(OpsService.name);
  private timer: ReturnType<typeof setInterval> | null = null;

  constructor(
    private readonly prisma: PrismaService,
    private readonly config: ConfigService<Env, true>,
    private readonly scans: ScansService,
  ) {}

  onModuleInit(): void {
    if (process.env.NODE_ENV === "test") return;
    const ms = 60_000;
    this.timer = setInterval(() => {
      void this.pollOnChainWatches().catch((error: unknown) => {
        this.log.warn(error instanceof Error ? error.message : String(error));
      });
      void this.applyRetention().catch((error: unknown) => {
        this.log.warn(error instanceof Error ? error.message : String(error));
      });
    }, ms);
    this.timer.unref?.();
  }

  onModuleDestroy(): void {
    if (this.timer) clearInterval(this.timer);
  }

  async createChannel(principal: AuthenticatedPrincipal, input: unknown) {
    const data = createNotificationChannelSchema.parse(input);
    const row = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.notificationChannel.create({
        data: {
          tenantId: principal.tenantId,
          name: data.name,
          channel: data.channel,
          targetUrl: data.targetUrl,
          createdBy: principal.userId,
          updatedBy: principal.userId,
        },
      }),
    );
    return toNotificationChannel(row);
  }

  async listChannels(principal: AuthenticatedPrincipal) {
    const rows = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.notificationChannel.findMany({
        where: { tenantId: principal.tenantId },
        orderBy: { createdAt: "desc" },
      }),
    );
    return rows.map(toNotificationChannel);
  }

  async listAlerts(principal: AuthenticatedPrincipal) {
    const rows = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.alert.findMany({
        where: { tenantId: principal.tenantId },
        orderBy: { createdAt: "desc" },
        take: 100,
      }),
    );
    return rows.map(toAlert);
  }

  async createGitWebhook(principal: AuthenticatedPrincipal, input: unknown) {
    const data = createGitWebhookSchema.parse(input);
    const pepper = this.config.get("OMNIVIGIL_API_KEY_PEPPER", { infer: true });
    const { raw, prefix } = generateWebhookSecret();
    const row = await this.prisma.withTenant(principal.tenantId, async (tx) => {
      const project = await tx.project.findFirst({
        where: { id: data.projectId, tenantId: principal.tenantId, deletedAt: null },
      });
      if (!project) throw new AppError("not_found", "project not found");
      return tx.gitWebhookEndpoint.create({
        data: {
          tenantId: principal.tenantId,
          projectId: data.projectId,
          provider: data.provider,
          name: data.name,
          secretHash: encryptSecret(raw, pepper),
          secretPrefix: prefix,
          createdBy: principal.userId,
        },
      });
    });
    return {
      id: row.id,
      projectId: row.projectId,
      provider: row.provider,
      name: row.name,
      prefix,
      rawSecret: raw,
      ingestPath: `/v1/hooks/git/${row.id}`,
      createdAt: row.createdAt,
    };
  }

  async listGitWebhooks(principal: AuthenticatedPrincipal) {
    const rows = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.gitWebhookEndpoint.findMany({
        where: { tenantId: principal.tenantId },
        orderBy: { createdAt: "desc" },
      }),
    );
    return rows.map((row) => ({
      id: row.id,
      projectId: row.projectId,
      provider: row.provider,
      name: row.name,
      prefix: row.secretPrefix,
      ingestPath: `/v1/hooks/git/${row.id}`,
      createdAt: row.createdAt,
    }));
  }

  async ingestGitWebhook(opts: {
    id: string;
    rawBody: string;
    githubSignature?: string;
    gitlabToken?: string;
    parsed: ParsedGitEvent;
  }) {
    const endpoint = await this.prisma.gitWebhookEndpoint.findFirst({ where: { id: opts.id } });
    if (!endpoint) throw new AppError("not_found", "webhook endpoint not found");
    const pepper = this.config.get("OMNIVIGIL_API_KEY_PEPPER", { infer: true });
    const secret = decryptSecret(endpoint.secretHash, pepper);
    const githubOk = opts.githubSignature ? verifyHmacSha256(opts.rawBody, secret, opts.githubSignature) : false;
    const gitlabOk = opts.gitlabToken ? timingSafe(opts.gitlabToken, secret) : false;
    if (!githubOk && !gitlabOk) {
      throw new AppError("unauthorized", "invalid webhook signature");
    }
    if (opts.parsed.event === "ping" || !opts.parsed.shouldScan) {
      return { accepted: true, scanned: false, event: opts.parsed.event };
    }
    const trigger = opts.parsed.event === "pull_request" || opts.parsed.event === "merge_request" ? "git_pr" : "git_push";
    await this.prisma.withTenant(endpoint.tenantId, (tx) =>
      tx.auditEvent.create({
        data: {
          tenantId: endpoint.tenantId,
          actorUserId: null,
          action: "webhook.ingest",
          entityType: "git_webhook",
          entityId: endpoint.id,
          metadata: { event: opts.parsed.event, repository: opts.parsed.repository ?? null },
        },
      }),
    );
    const scan = await this.scans.enqueue({
      tenantId: endpoint.tenantId,
      userId: endpoint.createdBy,
      projectId: endpoint.projectId,
      engine: "orchestrated",
      trigger,
    });
    return { accepted: true, scanned: true, event: opts.parsed.event, scanId: scan.id };
  }

  async createOnChainWatch(principal: AuthenticatedPrincipal, input: unknown) {
    const data = createOnChainWatchSchema.parse(input);
    const row = await this.prisma.withTenant(principal.tenantId, async (tx) => {
      const asset = await tx.asset.findFirst({
        where: { id: data.assetId, tenantId: principal.tenantId, deletedAt: null },
      });
      if (!asset) throw new AppError("not_found", "asset not found");
      if (asset.type !== "contract") {
        throw new AppError("validation_error", "on-chain watches require a contract asset");
      }
      return tx.onChainWatch.create({
        data: {
          tenantId: principal.tenantId,
          assetId: data.assetId,
          enabled: true,
          createdBy: principal.userId,
        },
      });
    });
    return {
      id: row.id,
      assetId: row.assetId,
      enabled: row.enabled,
      lastBytecodeHash: row.lastBytecodeHash,
      lastPolledAt: row.lastPolledAt,
    };
  }

  async listOnChainWatches(principal: AuthenticatedPrincipal) {
    return this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.onChainWatch.findMany({
        where: { tenantId: principal.tenantId },
        orderBy: { createdAt: "desc" },
      }),
    );
  }

  async pollOnChainWatches(): Promise<void> {
    const watches = await this.prisma.onChainWatch.findMany({
      where: { enabled: true },
      include: { asset: true },
      take: 50,
    });
    for (const watch of watches) {
      const parsed = contractAssetConfigSchema.safeParse(watch.asset.config);
      if (!parsed.success) continue;
      const snapshot = await pollContract({
        chainId: parsed.data.chainId,
        address: parsed.data.address,
        rpcUrl: rpcUrlForChain(parsed.data.chainId, process.env.OMNIVIGIL_RPC_ALLOWLIST),
      });
      const changed = bytecodeChanged(watch.lastBytecodeHash, snapshot.bytecodeHash);
      await this.prisma.withTenant(watch.tenantId, (tx) =>
        tx.onChainWatch.update({
          where: { id: watch.id },
          data: { lastBytecodeHash: snapshot.bytecodeHash, lastPolledAt: new Date() },
        }),
      );
      if (!changed) continue;
      await this.scans.enqueue({
        tenantId: watch.tenantId,
        userId: watch.createdBy,
        projectId: watch.asset.projectId,
        assetId: watch.assetId,
        engine: "blockchain",
        trigger: "onchain",
      });
    }
  }

  async applyRetention(): Promise<void> {
    const tenants = await this.prisma.tenant.findMany({
      where: { deletedAt: null },
      select: { id: true, retentionDays: true },
    });
    const now = new Date();
    for (const tenant of tenants) {
      const cutoff = new Date(now.getTime() - tenant.retentionDays * 24 * 60 * 60 * 1000);
      await this.prisma.withTenant(tenant.id, async (tx) => {
        const staleAlerts = await tx.alert.findMany({
          where: { tenantId: tenant.id },
          select: { id: true, createdAt: true },
        });
        const purgeIds = staleAlerts.filter((row) => shouldPurge(row.createdAt, tenant.retentionDays, now)).map((row) => row.id);
        const alerts =
          purgeIds.length === 0
            ? { count: 0 }
            : await tx.alert.deleteMany({
                where: { tenantId: tenant.id, id: { in: purgeIds } },
              });
        const reports = await tx.report.updateMany({
          where: { tenantId: tenant.id, deletedAt: null, createdAt: { lt: cutoff } },
          data: { deletedAt: now },
        });
        if (alerts.count > 0 || reports.count > 0) {
          await tx.auditEvent.create({
            data: {
              tenantId: tenant.id,
              actorUserId: null,
              action: "retention.purge",
              entityType: "tenant",
              entityId: tenant.id,
              metadata: { alerts: alerts.count, reports: reports.count, cutoff: cutoff.toISOString() },
            },
          });
        }
      });
    }
  }
}

function timingSafe(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  if (left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}
