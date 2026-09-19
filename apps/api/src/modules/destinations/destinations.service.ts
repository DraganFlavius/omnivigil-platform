import { Injectable } from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import {
  AppError,
  createDestinationSchema,
  type AuthenticatedPrincipal,
  type DestinationEvent,
  type TenantDestination,
} from "@omnivigil/core";
import { encryptSecret } from "../../common/crypto";
import type { Env } from "../../config/env";
import { PrismaService } from "../../prisma/prisma.service";

const DEFAULT_EVENTS: DestinationEvent[] = ["scan.completed", "finding.regressed"];
const MAX_EMAIL_DESTINATIONS = 3;

function isEmailAddress(value: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value) && value.length <= 320;
}

@Injectable()
export class DestinationsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly config: ConfigService<Env, true>,
  ) {}

  async create(principal: AuthenticatedPrincipal, input: unknown) {
    const data = createDestinationSchema.parse(input);
    if (data.type === "email") {
      return this.createEmail(principal, data.address ?? "");
    }
    if (data.type !== "webhook" || !data.url || !data.secret) {
      throw new AppError("validation_error", "webhook requires url and secret");
    }
    return this.createWebhook(principal, data.url, data.secret);
  }

  private async createEmail(principal: AuthenticatedPrincipal, addressRaw: string) {
    const address = addressRaw.trim().toLowerCase();
    if (!isEmailAddress(address)) {
      throw new AppError("unprocessable", "invalid email address");
    }
    const pepper = this.config.get("OMNIVIGIL_API_KEY_PEPPER", { infer: true });
    const secretHash = encryptSecret("email-no-secret", pepper);
    const row = await this.prisma.withTenant(principal.tenantId, async (tx) => {
      const activeEmail = await tx.tenantDestination.count({
        where: { tenantId: principal.tenantId, type: "email", disabledAt: null },
      });
      if (activeEmail >= MAX_EMAIL_DESTINATIONS) {
        throw new AppError("conflict", "at most 3 active email destinations per tenant");
      }
      const dup = await tx.tenantDestination.findFirst({
        where: { tenantId: principal.tenantId, type: "email", url: address, disabledAt: null },
      });
      if (dup) {
        throw new AppError("conflict", "email destination already registered");
      }
      const created = await tx.tenantDestination.create({
        data: {
          tenantId: principal.tenantId,
          type: "email",
          url: address,
          secretHash,
          keyPrefix: "email",
          events: DEFAULT_EVENTS,
          createdBy: principal.userId,
        },
      });
      await tx.auditEvent.create({
        data: {
          tenantId: principal.tenantId,
          actorUserId: principal.userId,
          action: "destination.create",
          entityType: "destination",
          entityId: created.id,
          metadata: { type: "email", address },
        },
      });
      return created;
    });
    return toPublicDestination(row);
  }

  private async createWebhook(principal: AuthenticatedPrincipal, url: string, secret: string) {
    const pepper = this.config.get("OMNIVIGIL_API_KEY_PEPPER", { infer: true });
    const keyPrefix = secret.slice(0, 12);
    const secretHash = encryptSecret(secret, pepper);
    const row = await this.prisma.withTenant(principal.tenantId, async (tx) => {
      const dup = await tx.tenantDestination.findFirst({
        where: { tenantId: principal.tenantId, url, disabledAt: null },
      });
      if (dup) {
        throw new AppError("conflict", "destination url already registered");
      }
      const created = await tx.tenantDestination.create({
        data: {
          tenantId: principal.tenantId,
          type: "webhook",
          url,
          secretHash,
          keyPrefix,
          events: DEFAULT_EVENTS,
          createdBy: principal.userId,
        },
      });
      await tx.auditEvent.create({
        data: {
          tenantId: principal.tenantId,
          actorUserId: principal.userId,
          action: "destination.create",
          entityType: "destination",
          entityId: created.id,
          metadata: { type: "webhook", url, keyPrefix },
        },
      });
      return created;
    });
    return {
      ...toPublicDestination(row),
      secret,
    };
  }

  async list(principal: AuthenticatedPrincipal): Promise<TenantDestination[]> {
    const rows = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.tenantDestination.findMany({
        where: { tenantId: principal.tenantId },
        orderBy: { createdAt: "desc" },
      }),
    );
    return rows.map(toPublicDestination);
  }

  async disable(principal: AuthenticatedPrincipal, id: string): Promise<{ id: string; disabledAt: Date }> {
    const row = await this.prisma.withTenant(principal.tenantId, async (tx) => {
      const existing = await tx.tenantDestination.findFirst({
        where: { id, tenantId: principal.tenantId, disabledAt: null },
      });
      if (!existing) throw new AppError("not_found", "destination not found");
      return tx.tenantDestination.update({
        where: { id },
        data: { disabledAt: new Date() },
      });
    });
    return { id: row.id, disabledAt: row.disabledAt! };
  }
}

function toPublicDestination(row: {
  id: string;
  tenantId: string;
  type: "webhook" | "email";
  url: string;
  keyPrefix: string;
  events: string[];
  createdBy: string;
  createdAt: Date;
  disabledAt: Date | null;
}): TenantDestination {
  return {
    id: row.id,
    tenantId: row.tenantId,
    type: row.type,
    url: row.url,
    keyPrefix: row.keyPrefix,
    events: row.events.filter((event): event is DestinationEvent =>
      event === "scan.completed" || event === "finding.regressed",
    ),
    createdBy: row.createdBy,
    createdAt: row.createdAt,
    disabledAt: row.disabledAt,
  };
}
