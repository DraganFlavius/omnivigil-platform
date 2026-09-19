import { Injectable } from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import {
  AppError,
  INGEST_KEY_PREFIX,
  createIngestKeySchema,
  ingestFindingsBodySchema,
  type AuthenticatedPrincipal,
} from "@omnivigil/core";
import { decryptSecret, encryptSecret, generateIngestKey } from "../../common/crypto";
import type { Env } from "../../config/env";
import { PrismaService } from "../../prisma/prisma.service";
import { assertTenantCanScan } from "../tenants/tenant-active";
import { upsertFindingDraft } from "../scans/finding-ingest";
import {
  INGEST_MAX_BODY_BYTES,
  assertIngestTimestamp,
  sha256Hex,
  verifyIngestSignature,
} from "./ingest-hmac";
import { allowIngestKeyRate } from "./ingest-rate";
import { ingestReplayKey, rememberIngestReplay } from "./ingest-replay";
import { ingestFindingToDraft } from "./ingest-sanitize";

const ALLOWED_SCAN_STATUSES = new Set(["queued", "running", "completed"]);

export interface IngestKeyPublic {
  id: string;
  name: string;
  keyPrefix: string;
  scopes: string[];
  createdAt: Date;
  lastUsedAt: Date | null;
  revokedAt: Date | null;
}

@Injectable()
export class IngestService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly config: ConfigService<Env, true>,
  ) {}

  async createKey(principal: AuthenticatedPrincipal, input: unknown): Promise<IngestKeyPublic & { secret: string }> {
    const data = createIngestKeySchema.parse(input ?? {});
    const { raw, prefix } = generateIngestKey();
    const pepper = this.config.get("OMNIVIGIL_API_KEY_PEPPER", { infer: true });
    const secretHash = encryptSecret(raw, pepper);
    const row = await this.prisma.withTenant(principal.tenantId, async (tx) => {
      const created = await tx.ingestKey.create({
        data: {
          tenantId: principal.tenantId,
          name: data.name,
          keyPrefix: prefix,
          secretHash,
          scopes: ["finding:ingest"],
          createdBy: principal.userId,
        },
      });
      await tx.auditEvent.create({
        data: {
          tenantId: principal.tenantId,
          actorUserId: principal.userId,
          action: "ingest_key.create",
          entityType: "ingest_key",
          entityId: created.id,
          metadata: { name: data.name, keyPrefix: prefix },
        },
      });
      return created;
    });
    return { ...toPublic(row), secret: raw };
  }

  async listKeys(principal: AuthenticatedPrincipal): Promise<IngestKeyPublic[]> {
    const rows = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.ingestKey.findMany({
        where: { tenantId: principal.tenantId },
        orderBy: { createdAt: "desc" },
      }),
    );
    return rows.map(toPublic);
  }

  async revokeKey(principal: AuthenticatedPrincipal, id: string): Promise<void> {
    const updated = await this.prisma.withTenant(principal.tenantId, async (tx) => {
      const existing = await tx.ingestKey.findFirst({
        where: { id, tenantId: principal.tenantId, revokedAt: null },
      });
      if (!existing) return { count: 0 };
      await tx.ingestKey.update({
        where: { id },
        data: { revokedAt: new Date() },
      });
      await tx.auditEvent.create({
        data: {
          tenantId: principal.tenantId,
          actorUserId: principal.userId,
          action: "ingest_key.revoke",
          entityType: "ingest_key",
          entityId: existing.id,
          metadata: { keyPrefix: existing.keyPrefix },
        },
      });
      return { count: 1 };
    });
    if (updated.count === 0) throw new AppError("not_found", "ingest key not found");
  }

  async ingestFindings(opts: {
    ingestKeyHeader: string | undefined;
    timestampHeader: string | undefined;
    signatureHeader: string | undefined;
    rawBody: string;
  }): Promise<{ accepted: number; findings: Array<{ id: string; fingerprint: string; action: string }> }> {
    if (Buffer.byteLength(opts.rawBody, "utf8") > INGEST_MAX_BODY_BYTES) {
      throw new AppError("validation_error", "ingest body exceeds 512KB");
    }
    const prefix = (opts.ingestKeyHeader ?? "").trim();
    if (!prefix.startsWith(INGEST_KEY_PREFIX)) {
      throw new AppError("unauthorized", "invalid ingest signature");
    }
    let ts: number;
    try {
      ts = assertIngestTimestamp(opts.timestampHeader ?? "");
    } catch {
      throw new AppError("unauthorized", "ingest timestamp skew");
    }
    const key = await this.prisma.withIdentityLookup((tx) =>
      tx.ingestKey.findFirst({
        where: { keyPrefix: prefix, revokedAt: null },
      }),
    );
    if (!key) throw new AppError("unauthorized", "invalid ingest signature");
    const tenant = await this.prisma.tenant.findFirst({
      where: { id: key.tenantId, deletedAt: null },
      select: { status: true, suspendedAt: true, deletedAt: true },
    });
    assertTenantCanScan(tenant);
    if (!allowIngestKeyRate(key.id)) {
      throw new AppError("rate_limited", "rate limit exceeded", { retryAfterSec: 60 });
    }
    const pepper = this.config.get("OMNIVIGIL_API_KEY_PEPPER", { infer: true });
    let secret: string;
    try {
      secret = decryptSecret(key.secretHash, pepper);
    } catch {
      throw new AppError("unauthorized", "invalid ingest signature");
    }
    if (!verifyIngestSignature(secret, opts.timestampHeader ?? "", opts.rawBody, opts.signatureHeader ?? "")) {
      throw new AppError("unauthorized", "invalid ingest signature");
    }
    const bodyHash = sha256Hex(opts.rawBody);
    if (rememberIngestReplay(ingestReplayKey(key.id, ts, bodyHash))) {
      throw new AppError("unauthorized", "ingest replay rejected");
    }
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(opts.rawBody) as unknown;
    } catch {
      throw new AppError("validation_error", "ingest body is not JSON");
    }
    const body = ingestFindingsBodySchema.parse(parsedJson);
    const tenantId = key.tenantId;
    return this.prisma.withTenant(tenantId, async (tx) => {
      const scan = await tx.scan.findFirst({
        where: { id: body.scanId, tenantId },
      });
      if (!scan || !ALLOWED_SCAN_STATUSES.has(scan.status)) {
        throw new AppError("not_found", "scan not found");
      }
      if (!scan.assetId) {
        throw new AppError("unprocessable", "scan has no asset");
      }
      const asset = await tx.asset.findFirst({
        where: { id: scan.assetId, tenantId },
        select: { id: true, type: true, chainId: true, address: true },
      });
      if (!asset) throw new AppError("not_found", "asset not found");
      const results: Array<{ id: string; fingerprint: string; action: string }> = [];
      for (const finding of body.findings) {
        const persisted = await upsertFindingDraft(tx, {
          tenantId,
          scanId: scan.id,
          projectId: scan.projectId,
          actorUserId: key.createdBy,
          draft: ingestFindingToDraft(finding, asset.id),
          asset,
          attackPathEdges: [],
        });
        results.push({ id: persisted.id, fingerprint: persisted.fingerprint, action: persisted.action });
      }
      await tx.ingestKey.update({
        where: { id: key.id },
        data: { lastUsedAt: new Date() },
      });
      await tx.auditEvent.create({
        data: {
          tenantId,
          actorUserId: key.createdBy,
          action: "ingest.findings",
          entityType: "scan",
          entityId: scan.id,
          metadata: { accepted: results.length, keyPrefix: key.keyPrefix, ingestKeyId: key.id },
        },
      });
      return { accepted: results.length, findings: results };
    });
  }
}

function toPublic(row: {
  id: string;
  name: string;
  keyPrefix: string;
  scopes: string[];
  createdAt: Date;
  lastUsedAt: Date | null;
  revokedAt: Date | null;
}): IngestKeyPublic {
  return {
    id: row.id,
    name: row.name,
    keyPrefix: row.keyPrefix,
    scopes: row.scopes,
    createdAt: row.createdAt,
    lastUsedAt: row.lastUsedAt,
    revokedAt: row.revokedAt,
  };
}
