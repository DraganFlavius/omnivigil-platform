import { Injectable } from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import {
  buildDestinationPayload,
  deliverDestinationWebhook,
  planDestinationEvents,
  type WebhookFinding,
} from "@omnivigil/orchestrator";
import type { Prisma } from "@prisma/client";
import { decryptSecret } from "../../common/crypto";
import type { Env } from "../../config/env";
import { PrismaService } from "../../prisma/prisma.service";
import { ensureSarifReport } from "../scans/scan-persist";

@Injectable()
export class DestinationDispatchService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly config: ConfigService<Env, true>,
  ) {}

  async dispatchAfterScan(args: {
    tenantId: string;
    projectId: string;
    scanId: string;
    tenantName: string;
    projectName: string;
    actorUserId: string | null;
    newFindings: WebhookFinding[];
    regressedFindings: WebhookFinding[];
    sarifReportId?: string | null;
    fetchImpl?: typeof fetch;
    lookup?: (hostname: string) => Promise<string[]>;
  }): Promise<void> {
    const pepper = this.config.get("OMNIVIGIL_API_KEY_PEPPER", { infer: true });
    const loaded = await this.prisma.withTenant(args.tenantId, async (tx) => {
      const sarifReportId =
        args.sarifReportId ??
        (await ensureSarifReport(tx, {
          tenantId: args.tenantId,
          projectId: args.projectId,
          scanId: args.scanId,
          tenantName: args.tenantName,
          projectName: args.projectName,
          actorUserId: args.actorUserId,
          findings: [],
          attackPaths: [],
        }));
      const rows = await tx.tenantDestination.findMany({
        where: { tenantId: args.tenantId, disabledAt: null, type: "webhook" },
      });
      return { sarifReportId, rows };
    });
    const planned = planDestinationEvents({
      newFindings: args.newFindings,
      regressedFindings: args.regressedFindings,
    });
    for (const row of loaded.rows) {
      let secret: string;
      try {
        secret = decryptSecret(row.secretHash, pepper);
      } catch {
        await this.audit(args.tenantId, args.actorUserId, row.id, "fail", {
          event: "scan.completed",
          reason: "secret_unreadable",
        });
        continue;
      }
      for (const item of planned) {
        if (!row.events.includes(item.event)) continue;
        const payload = buildDestinationPayload({
          event: item.event,
          tenantId: args.tenantId,
          projectId: args.projectId,
          scanId: args.scanId,
          findings: item.findings,
          sarifReportId: loaded.sarifReportId,
        });
        const result = await deliverDestinationWebhook(
          { url: row.url, secret, payload },
          args.fetchImpl,
          args.lookup,
        );
        await this.audit(args.tenantId, args.actorUserId, row.id, result.delivered ? "success" : "fail", {
          event: item.event,
          status: result.status,
          attempts: result.attempts,
          error: result.errorMessage,
        });
      }
    }
  }

  private audit(
    tenantId: string,
    actorUserId: string | null,
    destinationId: string,
    result: "success" | "fail",
    metadata: Prisma.InputJsonValue,
  ) {
    return this.prisma.withTenant(tenantId, (tx) =>
      tx.auditEvent.create({
        data: {
          tenantId,
          actorUserId,
          action: result === "success" ? "destination.dispatch.success" : "destination.dispatch.fail",
          entityType: "destination",
          entityId: destinationId,
          metadata: { result, ...(metadata as object) },
        },
      }),
    );
  }
}
