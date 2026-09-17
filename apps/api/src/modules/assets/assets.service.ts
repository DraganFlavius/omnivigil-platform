import { Injectable } from "@nestjs/common";
import {
  AppError,
  checksumAddress,
  createAssetSchema,
  updateAssetSchema,
  type Asset,
  type AuthenticatedPrincipal,
} from "@omnivigil/core";
import type { Prisma } from "@prisma/client";
import { toAsset } from "../../common/mappers";
import { isUniqueViolation } from "../../common/http";
import { PrismaService } from "../../prisma/prisma.service";

@Injectable()
export class AssetsService {
  constructor(private readonly prisma: PrismaService) {}

  async create(
    principal: AuthenticatedPrincipal,
    projectId: string,
    input: unknown,
  ): Promise<Asset> {
    const data = createAssetSchema.parse(input);
    const project = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.project.findFirst({
        where: { id: projectId, tenantId: principal.tenantId, deletedAt: null },
      }),
    );
    if (!project) {
      throw new AppError("not_found", "project not found");
    }
    const chainId = data.type === "contract" ? data.config.chainId : null;
    const address =
      data.type === "contract"
        ? data.config.vm === "solana" || data.config.vm === "sui" || data.config.vm === "aptos"
          ? data.config.address
          : checksumAddress(data.config.address)
        : null;
    try {
      const row = await this.prisma.withTenant(principal.tenantId, (tx) =>
        tx.asset.create({
          data: {
            tenantId: principal.tenantId,
            projectId,
            name: data.name,
            description: data.description ?? null,
            type: data.type,
            config: data.config as Prisma.InputJsonValue,
            chainId,
            address,
            createdBy: principal.userId,
            updatedBy: principal.userId,
          },
        }),
      );
      return toAsset(row);
    } catch (error) {
      if (isUniqueViolation(error)) {
        throw new AppError("conflict", "contract asset already exists for this chain and address");
      }
      throw error;
    }
  }

  async list(principal: AuthenticatedPrincipal, projectId: string): Promise<Asset[]> {
    const project = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.project.findFirst({
        where: { id: projectId, tenantId: principal.tenantId, deletedAt: null },
      }),
    );
    if (!project) {
      throw new AppError("not_found", "project not found");
    }
    const rows = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.asset.findMany({
        where: { tenantId: principal.tenantId, projectId, deletedAt: null },
        orderBy: { createdAt: "desc" },
      }),
    );
    return rows.map(toAsset);
  }

  async get(principal: AuthenticatedPrincipal, id: string): Promise<Asset> {
    const row = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.asset.findFirst({
        where: { id, tenantId: principal.tenantId, deletedAt: null },
      }),
    );
    if (!row) {
      throw new AppError("not_found", "asset not found");
    }
    return toAsset(row);
  }

  async update(principal: AuthenticatedPrincipal, id: string, input: unknown): Promise<Asset> {
    await this.get(principal, id);
    const data = updateAssetSchema.parse(input);
    const row = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.asset.update({
        where: { id },
        data: {
          name: data.name,
          description: data.description,
          updatedBy: principal.userId,
        },
      }),
    );
    return toAsset(row);
  }

  async remove(principal: AuthenticatedPrincipal, id: string): Promise<void> {
    await this.get(principal, id);
    await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.asset.update({
        where: { id },
        data: { deletedAt: new Date(), updatedBy: principal.userId },
      }),
    );
  }
}
