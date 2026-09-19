import { Injectable } from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import {
  AppError,
  INVITE_ACCEPT_PATH,
  inviteMemberSchema,
  type AuthenticatedPrincipal,
  type InviteRole,
  type UserStatus,
} from "@omnivigil/core";
import type { Env } from "../../config/env";
import { generateInviteToken, hashApiKey, hashPassword } from "../../common/crypto";
import { PrismaService } from "../../prisma/prisma.service";
import { randomBytes } from "node:crypto";

const INVITE_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export type MemberListItem = {
  userId: string;
  email: string;
  role: string;
  status: UserStatus;
};

export type InviteResult = {
  userId: string;
  email: string;
  role: string;
  status?: UserStatus;
  inviteUrl?: string;
  inviteToken?: string;
  invited?: boolean;
  existingUser?: boolean;
};

@Injectable()
export class MembersService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly config: ConfigService<Env, true>,
  ) {}

  async list(principal: AuthenticatedPrincipal): Promise<MemberListItem[]> {
    const rows = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.tenantMembership.findMany({
        where: { tenantId: principal.tenantId },
        orderBy: { createdAt: "asc" },
        include: {
          user: { select: { id: true, email: true, status: true, deletedAt: true } },
        },
      }),
    );
    return rows
      .filter((row) => !row.user.deletedAt)
      .map((row) => ({
        userId: row.userId,
        email: row.user.email,
        role: row.role,
        status: row.user.status as UserStatus,
      }));
  }

  async invite(principal: AuthenticatedPrincipal, input: unknown): Promise<InviteResult> {
    if (principal.role !== "owner" && principal.role !== "admin") {
      throw new AppError("forbidden", "only owner or admin can invite members");
    }
    const data = inviteMemberSchema.parse(input);
    const email = data.email;
    const role = data.role as InviteRole;

    const existing = await this.prisma.withIdentityLookup((tx) =>
      tx.user.findFirst({ where: { email, deletedAt: null } }),
    );

    if (existing) {
      return this.inviteExistingUser(principal, existing, role);
    }

    const { raw } = generateInviteToken();
    const pepper = this.config.get("OMNIVIGIL_API_KEY_PEPPER", { infer: true });
    const inviteTokenHash = hashApiKey(raw, pepper);
    const passwordHash = await hashPassword(`invite:${randomBytes(32).toString("hex")}`);
    const inviteExpiresAt = new Date(Date.now() + INVITE_TTL_MS);

    const created = await this.prisma.withTenant(principal.tenantId, async (tx) => {
      const user = await tx.user.create({
        data: {
          tenantId: principal.tenantId,
          email,
          name: email.split("@")[0]!.slice(0, 120),
          role,
          status: "invited",
          passwordHash,
          inviteTokenHash,
          inviteExpiresAt,
          createdBy: principal.userId,
          updatedBy: principal.userId,
        },
      });
      await tx.tenantMembership.create({
        data: { userId: user.id, tenantId: principal.tenantId, role },
      });
      await tx.auditEvent.create({
        data: {
          tenantId: principal.tenantId,
          actorUserId: principal.userId,
          action: "member.invited",
          entityType: "user",
          entityId: user.id,
          metadata: { email, role, existingUser: false },
        },
      });
      return user;
    });

    return {
      userId: created.id,
      email: created.email,
      role,
      status: "invited",
      inviteUrl: INVITE_ACCEPT_PATH,
      inviteToken: raw,
    };
  }

  private async inviteExistingUser(
    principal: AuthenticatedPrincipal,
    existing: { id: string; email: string },
    role: InviteRole,
  ): Promise<InviteResult> {
    const result = await this.prisma.withTenant(principal.tenantId, async (tx) => {
      const membership = await tx.tenantMembership.findUnique({
        where: { userId_tenantId: { userId: existing.id, tenantId: principal.tenantId } },
      });
      if (membership) {
        throw new AppError("already_member", "already_member");
      }
      await tx.tenantMembership.create({
        data: { userId: existing.id, tenantId: principal.tenantId, role },
      });
      await tx.auditEvent.create({
        data: {
          tenantId: principal.tenantId,
          actorUserId: principal.userId,
          action: "member.invited",
          entityType: "user",
          entityId: existing.id,
          metadata: { email: existing.email, role, existingUser: true },
        },
      });
      return {
        userId: existing.id,
        email: existing.email,
        role,
        invited: true,
        existingUser: true,
      };
    });
    return result;
  }

  async remove(principal: AuthenticatedPrincipal, userId: string): Promise<{ ok: true }> {
    if (principal.role !== "owner" && principal.role !== "admin") {
      throw new AppError("forbidden", "only owner or admin can remove members");
    }
    await this.prisma.withTenant(principal.tenantId, async (tx) => {
      const membership = await tx.tenantMembership.findUnique({
        where: { userId_tenantId: { userId, tenantId: principal.tenantId } },
      });
      if (!membership) {
        throw new AppError("not_found", "member not found");
      }
      if (membership.role === "owner") {
        const owners = await tx.tenantMembership.count({
          where: { tenantId: principal.tenantId, role: "owner" },
        });
        if (owners <= 1) {
          throw new AppError("conflict", "cannot remove the last owner");
        }
      }
      await tx.tenantMembership.delete({ where: { id: membership.id } });
      await tx.auditEvent.create({
        data: {
          tenantId: principal.tenantId,
          actorUserId: principal.userId,
          action: "member.removed",
          entityType: "user",
          entityId: userId,
          metadata: { role: membership.role },
        },
      });
    });
    return { ok: true };
  }
}
