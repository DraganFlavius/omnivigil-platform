import { Injectable } from "@nestjs/common";
import {
  AppError,
  updateTenantSchema,
  updateTenantSettingsSchema,
  updateTenantStatusSchema,
  type AuthenticatedPrincipal,
  type Tenant,
} from "@omnivigil/core";
import { assertSsoConfig } from "@omnivigil/orchestrator";
import { Prisma } from "@prisma/client";
import { toTenant } from "../../common/mappers";
import { PrismaService } from "../../prisma/prisma.service";
import { exportGraceExpiresAt } from "./tenant-active";

@Injectable()
export class TenantsService {
  constructor(private readonly prisma: PrismaService) {}

  async list(principal: AuthenticatedPrincipal): Promise<Tenant[]> {
    const tenant = await this.get(principal, principal.tenantId);
    return [tenant];
  }

  async get(principal: AuthenticatedPrincipal, id: string): Promise<Tenant> {
    if (id !== principal.tenantId) {
      throw new AppError("not_found", "tenant not found");
    }
    const row = await this.prisma.tenant.findFirst({
      where: { id, deletedAt: null },
    });
    if (!row) {
      throw new AppError("not_found", "tenant not found");
    }
    return toTenant(row);
  }

  async update(principal: AuthenticatedPrincipal, id: string, input: unknown): Promise<Tenant> {
    if (id !== principal.tenantId) {
      throw new AppError("not_found", "tenant not found");
    }
    const data = updateTenantSchema.parse(input);
    const row = await this.prisma.tenant.findFirst({
      where: { id, deletedAt: null },
    });
    if (!row) {
      throw new AppError("not_found", "tenant not found");
    }
    const updated = await this.prisma.tenant.update({
      where: { id },
      data: {
        name: data.name,
        updatedBy: principal.userId,
      },
    });
    return toTenant(updated);
  }

  /** Owner self-offboard / reactivate. Uses TenantStatus active | suspended. */
  async updateStatus(
    principal: AuthenticatedPrincipal,
    id: string,
    input: unknown,
  ): Promise<Tenant & { exportHint?: { path: string; availableForDays: number; expiresAt: string } }> {
    if (id !== principal.tenantId) {
      throw new AppError("not_found", "tenant not found");
    }
    if (principal.role !== "owner") {
      throw new AppError("forbidden", "only the tenant owner can change status");
    }
    const data = updateTenantStatusSchema.parse(input);
    const row = await this.prisma.tenant.findFirst({
      where: { id, deletedAt: null },
    });
    if (!row) {
      throw new AppError("not_found", "tenant not found");
    }
    const previous = row.status;
    const now = new Date();
    const updated = await this.prisma.tenant.update({
      where: { id },
      data: {
        status: data.status,
        suspendedAt: data.status === "suspended" ? (row.suspendedAt ?? now) : null,
        updatedBy: principal.userId,
      },
    });
    if (previous !== data.status) {
      await this.prisma.withTenant(principal.tenantId, (tx) =>
        tx.auditEvent.create({
          data: {
            tenantId: principal.tenantId,
            actorUserId: principal.userId,
            action: "tenant.status_changed",
            entityType: "tenant",
            entityId: id,
            metadata: { from: previous, to: data.status },
          },
        }),
      );
    }
    const tenant = toTenant(updated);
    if (data.status === "suspended" && updated.suspendedAt) {
      return {
        ...tenant,
        exportHint: {
          path: "/v1/tenant/export",
          availableForDays: 7,
          expiresAt: exportGraceExpiresAt(updated.suspendedAt).toISOString(),
        },
      };
    }
    return tenant;
  }

  async updateSettings(principal: AuthenticatedPrincipal, id: string, input: unknown): Promise<Tenant> {
    if (id !== principal.tenantId) {
      throw new AppError("not_found", "tenant not found");
    }
    const data = updateTenantSettingsSchema.parse(input);
    if (data.ssoConfig) {
      assertSsoConfig(data.ssoConfig);
    }
    const row = await this.prisma.tenant.findFirst({
      where: { id, deletedAt: null },
    });
    if (!row) {
      throw new AppError("not_found", "tenant not found");
    }
    const updated = await this.prisma.tenant.update({
      where: { id },
      data: {
        retentionDays: data.retentionDays,
        ssoConfig:
          data.ssoConfig === undefined
            ? undefined
            : data.ssoConfig === null
              ? Prisma.JsonNull
              : (data.ssoConfig as Prisma.InputJsonValue),
        updatedBy: principal.userId,
      },
    });
    await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.auditEvent.create({
        data: {
          tenantId: principal.tenantId,
          actorUserId: principal.userId,
          action: "settings.update",
          entityType: "tenant",
          entityId: id,
          metadata: {
            retentionDays: data.retentionDays ?? null,
            ssoProvider: data.ssoConfig?.provider ?? null,
          },
        },
      }),
    );
    return toTenant(updated);
  }

  async remove(principal: AuthenticatedPrincipal, id: string): Promise<void> {
    if (id !== principal.tenantId) {
      throw new AppError("not_found", "tenant not found");
    }
    await this.prisma.tenant.update({
      where: { id },
      data: { deletedAt: new Date(), updatedBy: principal.userId },
    });
  }
}
