import { Injectable } from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import {
  AppError,
  checksumAddress,
  createAssetSchema,
  ownershipBindingMessage,
  ownershipDnsBodySchema,
  ownershipSigBodySchema,
  updateAssetSchema,
  type Asset,
  type AuthenticatedPrincipal,
} from "@omnivigil/core";
import type { Prisma } from "@prisma/client";
import { toAsset } from "../../common/mappers";
import { isUniqueViolation } from "../../common/http";
import type { Env } from "../../config/env";
import { PrismaService } from "../../prisma/prisma.service";
import { enforcePilotAssetQuota } from "../tenants/pilot-quota";
import { addressesMatch, recoverEoaAddress } from "./eoa-recover";
import {
  createDnsTxtResolver,
  issueOwnershipToken,
  ownershipHostnameFromAsset,
  ownershipTxtName,
  verifyOwnershipTxt,
  type TxtResolver,
} from "./ownership-dns";

@Injectable()
export class AssetsService {
  resolveTxt: TxtResolver = createDnsTxtResolver();

  constructor(
    private readonly prisma: PrismaService,
    private readonly config: ConfigService<Env, true>,
  ) {}

  async create(
    principal: AuthenticatedPrincipal,
    projectId: string,
    input: unknown,
  ): Promise<Asset> {
    const data = createAssetSchema.parse(input);
    const chainId = data.type === "contract" ? data.config.chainId : null;
    const address =
      data.type === "contract"
        ? data.config.vm === "solana" || data.config.vm === "sui" || data.config.vm === "aptos"
          ? data.config.address
          : checksumAddress(data.config.address)
        : null;
    try {
      const row = await this.prisma.withTenant(principal.tenantId, async (tx) => {
        await enforcePilotAssetQuota(tx, principal.tenantId);
        const project = await tx.project.findFirst({
          where: { id: projectId, tenantId: principal.tenantId, deletedAt: null },
        });
        if (!project) {
          throw new AppError("not_found", "project not found");
        }
        return tx.asset.create({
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
        });
      });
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

  async ownershipDns(principal: AuthenticatedPrincipal, id: string, rawBody: unknown) {
    const body = ownershipDnsBodySchema.parse(rawBody ?? {});
    const row = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.asset.findFirst({
        where: { id, tenantId: principal.tenantId, deletedAt: null },
      }),
    );
    if (!row) throw new AppError("not_found", "asset not found");
    const hostname = ownershipHostnameFromAsset(row);
    const txtName = ownershipTxtName(hostname);
    const action = body.action ?? (row.ownershipDnsToken ? "verify" : "start");
    if (action === "start") {
      const token = issueOwnershipToken();
      await this.prisma.withTenant(principal.tenantId, (tx) =>
        tx.asset.update({
          where: { id: row.id },
          data: { ownershipDnsToken: token, updatedBy: principal.userId },
        }),
      );
      return { status: "pending" as const, token, txtName, hostname };
    }
    if (!row.ownershipDnsToken) {
      throw new AppError("validation_error", "dns ownership has not been started");
    }
    let matched = false;
    try {
      matched = await verifyOwnershipTxt({
        hostname,
        token: row.ownershipDnsToken,
        resolveTxt: this.resolveTxt,
      });
    } catch (error) {
      if (error instanceof AppError) throw error;
      throw new AppError("unprocessable", "dns lookup failed");
    }
    const now = new Date();
    const updated = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.asset.update({
        where: { id: row.id },
        data: matched
          ? {
              ownershipStatus: "verified",
              ownershipMethod: "dns_txt",
              ownershipVerifiedAt: now,
              updatedBy: principal.userId,
            }
          : {
              ownershipStatus: "failed",
              updatedBy: principal.userId,
            },
      }),
    );
    return {
      status: updated.ownershipStatus,
      method: updated.ownershipMethod,
      txtName,
      hostname,
    };
  }

  async ownershipSig(principal: AuthenticatedPrincipal, id: string, rawBody: unknown) {
    const body = ownershipSigBodySchema.parse(rawBody);
    const row = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.asset.findFirst({
        where: { id, tenantId: principal.tenantId, deletedAt: null },
      }),
    );
    if (!row) throw new AppError("not_found", "asset not found");
    if (row.type !== "contract") {
      throw new AppError("validation_error", "signed ownership is only valid for contract assets");
    }
    if (!row.chainId || !row.address) {
      throw new AppError("validation_error", "contract asset is missing chainId or address");
    }
    const expected = ownershipBindingMessage(principal.tenantId, row.chainId, row.address);
    if (body.message !== expected) {
      throw new AppError("validation_error", "message must bind tenantId, chainId, and address");
    }
    let recovered: string;
    try {
      recovered = recoverEoaAddress(body.message, body.signature);
    } catch {
      throw new AppError("validation_error", "signature could not be recovered");
    }
    const matched = addressesMatch(recovered, row.address);
    const now = new Date();
    const updated = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.asset.update({
        where: { id: row.id },
        data: matched
          ? {
              ownershipStatus: "verified",
              ownershipMethod: "signed_message",
              ownershipVerifiedAt: now,
              updatedBy: principal.userId,
            }
          : {
              ownershipStatus: "failed",
              updatedBy: principal.userId,
            },
      }),
    );
    return {
      status: updated.ownershipStatus,
      method: updated.ownershipMethod,
      recovered,
    };
  }

  async ownershipDemo(principal: AuthenticatedPrincipal, id: string) {
    if (this.config.get("OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS") !== true) {
      throw new AppError("forbidden", "demo ownership is disabled");
    }
    const row = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.asset.findFirst({
        where: { id, tenantId: principal.tenantId, deletedAt: null },
      }),
    );
    if (!row) throw new AppError("not_found", "asset not found");
    const now = new Date();
    const updated = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.asset.update({
        where: { id: row.id },
        data: {
          ownershipStatus: "verified",
          ownershipMethod: "demo_flag",
          ownershipVerifiedAt: now,
          updatedBy: principal.userId,
        },
      }),
    );
    return toAsset(updated);
  }
}
