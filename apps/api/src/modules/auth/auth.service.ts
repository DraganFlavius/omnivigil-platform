import { Injectable } from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import { JwtService } from "@nestjs/jwt";
import {
  API_KEY_PREFIX,
  AppError,
  acceptInviteSchema,
  createApiKeySchema,
  createTenantSchema,
  loginSchema,
  oidcLoginSchema,
  switchTenantSchema,
  type AuthenticatedPrincipal,
  type SsoConfig,
  type Tenant,
  type TenantMembership,
  type User,
  type UserRole,
} from "@omnivigil/core";
import { assertSsoConfig, readJwtPayload, validateOidcClaims } from "@omnivigil/orchestrator";
import type { Tenant as TenantRow, User as UserRow } from "@prisma/client";
import type { Env } from "../../config/env";
import { generateApiKey, hashApiKey, hashPassword, looksLikeApiKey, verifyPassword } from "../../common/crypto";
import { parseAccessTokenPayload, principalMatchesToken } from "../../common/access-token";
import { randomBytes, randomUUID } from "node:crypto";
import { isUniqueViolation } from "../../common/http";
import { toPrincipal, toTenant, toUser } from "../../common/mappers";
import { PrismaService } from "../../prisma/prisma.service";
import { assertTenantAccessible } from "../tenants/tenant-active";
import { DEFAULT_API_KEY_SCOPES } from "./membership";
import {
  assertInviteAcceptThrottles,
  assertLoginThrottles,
  consumeAuthThrottle,
  createMemoryAuthThrottleStore,
  createPrismaAuthThrottleStore,
  loginIpKey,
  type AuthThrottleStore,
} from "./auth-throttle";

interface JwtPayload {
  sub: string;
  tid: string;
  tenant_id: string;
  jti: string;
  role: AuthenticatedPrincipal["role"];
  email: string;
  name: string;
}

export interface AuthTokenResponse {
  accessToken: string;
  tokenType: "Bearer";
  expiresIn: number;
  tenant: Tenant;
  user: User;
}

export interface ApiKeyCreated {
  id: string;
  name: string;
  prefix: string;
  rawKey: string;
  expiresAt: Date | null;
  createdAt: Date;
}

export interface ApiKeyView {
  id: string;
  name: string;
  prefix: string;
  lastUsedAt: Date | null;
  expiresAt: Date | null;
  revokedAt: Date | null;
  createdAt: Date;
}

@Injectable()
export class AuthService {
  private readonly throttles: AuthThrottleStore;

  constructor(
    private readonly prisma: PrismaService,
    private readonly jwt: JwtService,
    private readonly config: ConfigService<Env, true>,
    throttles?: AuthThrottleStore,
  ) {
    this.throttles =
      throttles ??
      (typeof (prisma as { $queryRaw?: unknown }).$queryRaw === "function"
        ? createPrismaAuthThrottleStore(prisma)
        : createMemoryAuthThrottleStore());
  }

  async register(input: unknown): Promise<AuthTokenResponse> {
    const data = createTenantSchema.parse(input);
    const passwordHash = await hashPassword(data.ownerPassword);

    try {
      const created = await this.prisma.$transaction(async (tx) => {
        const tenant = await tx.tenant.create({
          data: {
            name: data.name,
            slug: data.slug,
            status: "active",
          },
        });
        await tx.$executeRaw`SELECT set_config('app.current_tenant_id', ${tenant.id}, true)`;
        const user = await tx.user.create({
          data: {
            tenantId: tenant.id,
            email: data.ownerEmail.toLowerCase(),
            name: data.ownerName,
            role: "owner",
            status: "active",
            passwordHash,
            createdBy: null,
          },
        });
        await tx.tenantMembership.create({
          data: { userId: user.id, tenantId: tenant.id, role: "owner" },
        });
        await tx.tenant.update({
          where: { id: tenant.id },
          data: { createdBy: user.id, updatedBy: user.id },
        });
        return { tenant, user };
      });

      return this.issueToken(created.tenant, created.user, "owner");
    } catch (error) {
      if (isUniqueViolation(error)) {
        throw new AppError("conflict", "tenant slug or owner email already exists");
      }
      throw error;
    }
  }

  async login(input: unknown, opts?: { clientIp?: string }): Promise<AuthTokenResponse> {
    const data = loginSchema.parse(input);
    await assertLoginThrottles(this.throttles, {
      ip: opts?.clientIp ?? "0.0.0.0",
      email: data.email,
    });
    const user = await this.prisma.withIdentityLookup((tx) =>
      tx.user.findFirst({
        where: { email: data.email.toLowerCase(), deletedAt: null },
      }),
    );
    if (!user || !(await verifyPassword(data.password, user.passwordHash))) {
      throw new AppError("unauthorized", "invalid credentials");
    }
    if (user.status === "invited") {
      throw new AppError("unauthorized", "invite not accepted");
    }
    const issued = await this.issueSessionForExistingUser(user);
    await this.prisma.withTenant(user.tenantId, (tx) =>
      tx.auditEvent.create({
        data: {
          tenantId: user.tenantId,
          actorUserId: user.id,
          action: "auth.login.password",
          entityType: "user",
          entityId: user.id,
          metadata: { method: "password" },
        },
      }),
    );
    return issued;
  }

  /** Optional: OIDC start shares the login IP bucket (10 / 15m). */
  async throttleOidcStartIp(clientIp: string): Promise<void> {
    await consumeAuthThrottle(this.throttles, loginIpKey(clientIp));
  }

  /**
   * Human SSO: map a verified IdP email onto an existing user. JIT is off.
   * Default tenant is `users.tenantId`; switch-tenant is unchanged.
   */
  async loginFromVerifiedEmail(email: string, auditAction = "auth.login.oidc"): Promise<AuthTokenResponse> {
    const user = await this.prisma.withIdentityLookup((tx) =>
      tx.user.findFirst({
        where: { email: email.toLowerCase(), deletedAt: null },
      }),
    );
    if (!user) {
      throw new AppError("forbidden", "oidc_user_not_provisioned");
    }
    if (user.status === "invited") {
      throw new AppError("forbidden", "invite not accepted");
    }
    const issued = await this.issueSessionForExistingUser(user);
    await this.prisma.withTenant(user.tenantId, (tx) =>
      tx.auditEvent.create({
        data: {
          tenantId: user.tenantId,
          actorUserId: user.id,
          action: auditAction,
          entityType: "user",
          entityId: user.id,
          metadata: { provider: "oidc", jit: false },
        },
      }),
    );
    return issued;
  }

  private async issueSessionForExistingUser(user: UserRow): Promise<AuthTokenResponse> {
    const tenant = await this.prisma.tenant.findFirst({
      where: { id: user.tenantId, deletedAt: null },
    });
    assertTenantAccessible(tenant);
    const membership = await this.prisma.withTenant(user.tenantId, (tx) =>
      tx.tenantMembership.findUnique({
        where: { userId_tenantId: { userId: user.id, tenantId: user.tenantId } },
      }),
    );
    if (!membership) {
      throw new AppError("forbidden", "no membership in default tenant");
    }
    return this.issueToken(tenant, user, membership.role);
  }

  async loginOidc(input: unknown): Promise<AuthTokenResponse> {
    const data = oidcLoginSchema.parse(input);
    const tenant = await this.prisma.tenant.findFirst({
      where: { slug: data.tenantSlug, deletedAt: null },
    });
    assertTenantAccessible(tenant);
    const sso = (tenant.ssoConfig as SsoConfig | null) ?? { provider: "none" };
    assertSsoConfig(sso);
    const payload = readJwtPayload(data.idToken);
    validateOidcClaims(payload, sso);
    const emailRaw = payload.email ?? payload.preferred_username;
    if (typeof emailRaw !== "string" || !emailRaw.includes("@")) {
      throw new AppError("unauthorized", "oidc token is missing an email claim");
    }
    const email = emailRaw.toLowerCase();
    let user = await this.prisma.withIdentityLookup((tx) =>
      tx.user.findFirst({
        where: { email, deletedAt: null },
      }),
    );
    if (!user) {
      const passwordHash = await hashPassword(`oidc:${randomBytes(32).toString("hex")}`);
      user = await this.prisma.withTenant(tenant.id, (tx) =>
        tx.user.create({
          data: {
            tenantId: tenant.id,
            email,
            name: typeof payload.name === "string" ? payload.name.slice(0, 120) : email,
            role: "viewer",
            passwordHash,
          },
        }),
      );
      await this.prisma.withTenant(tenant.id, (tx) =>
        tx.tenantMembership.create({
          data: { userId: user!.id, tenantId: tenant.id, role: "viewer" },
        }),
      );
    } else {
      const existing = await this.prisma.withIdentityLookup((tx) =>
        tx.tenantMembership.findUnique({
          where: { userId_tenantId: { userId: user!.id, tenantId: tenant.id } },
        }),
      );
      if (!existing) {
        await this.prisma.withTenant(tenant.id, (tx) =>
          tx.tenantMembership.create({
            data: { userId: user!.id, tenantId: tenant.id, role: "viewer" },
          }),
        );
      }
    }
    const membership = await this.prisma.withTenant(tenant.id, (tx) =>
      tx.tenantMembership.findUnique({
        where: { userId_tenantId: { userId: user.id, tenantId: tenant.id } },
      }),
    );
    if (!membership) {
      throw new AppError("forbidden", "no membership in tenant");
    }
    await this.prisma.withTenant(tenant.id, (tx) =>
      tx.auditEvent.create({
        data: {
          tenantId: tenant.id,
          actorUserId: user!.id,
          action: "auth.login.oidc",
          entityType: "user",
          entityId: user!.id,
          metadata: { provider: "oidc" },
        },
      }),
    );
    const issued = await this.issueToken(tenant, user, membership.role);
    return issued;
  }

  samlAcs(): never {
    throw new AppError(
      "forbidden",
      "SAML 2.0 ACS is registered as an integration hook. Assertion consumption is not enabled in this control plane yet.",
    );
  }

  async authenticate(token: string): Promise<AuthenticatedPrincipal> {
    if (looksLikeApiKey(token) || token.startsWith(API_KEY_PREFIX)) {
      return this.authenticateApiKey(token);
    }
    return this.authenticateJwt(token);
  }

  async createApiKey(principal: AuthenticatedPrincipal, input: unknown): Promise<ApiKeyCreated> {
    const data = createApiKeySchema.parse(input);
    const { raw, prefix } = generateApiKey();
    const keyHash = hashApiKey(raw, this.config.get("OMNIVIGIL_API_KEY_PEPPER", { infer: true }));
    const expiresAt = data.expiresAt ? new Date(data.expiresAt) : null;

    const row = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.apiKey.create({
        data: {
          tenantId: principal.tenantId,
          userId: principal.userId,
          name: data.name,
          keyPrefix: prefix,
          keyHash,
          scopes: [...(data.scopes ?? DEFAULT_API_KEY_SCOPES)],
          expiresAt,
          createdBy: principal.userId,
          updatedBy: principal.userId,
        },
      }),
    );

    return {
      id: row.id,
      name: row.name,
      prefix: row.keyPrefix,
      rawKey: raw,
      expiresAt: row.expiresAt,
      createdAt: row.createdAt,
    };
  }

  async listApiKeys(principal: AuthenticatedPrincipal): Promise<ApiKeyView[]> {
    const rows = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.apiKey.findMany({
        where: { tenantId: principal.tenantId, userId: principal.userId },
        orderBy: { createdAt: "desc" },
      }),
    );
    return rows.map((row) => ({
      id: row.id,
      name: row.name,
      prefix: row.keyPrefix,
      lastUsedAt: row.lastUsedAt,
      expiresAt: row.expiresAt,
      revokedAt: row.revokedAt,
      createdAt: row.createdAt,
    }));
  }

  async revokeApiKey(principal: AuthenticatedPrincipal, id: string): Promise<void> {
    const updated = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.apiKey.updateMany({
        where: {
          id,
          tenantId: principal.tenantId,
          userId: principal.userId,
          revokedAt: null,
        },
        data: { revokedAt: new Date(), updatedBy: principal.userId },
      }),
    );
    if (updated.count === 0) {
      throw new AppError("not_found", "api key not found");
    }
  }

  async listMemberships(principal: AuthenticatedPrincipal): Promise<TenantMembership[]> {
    const rows = await this.prisma.withIdentityLookup((tx) =>
      tx.tenantMembership.findMany({
        where: { userId: principal.userId },
        include: { tenant: { select: { name: true, slug: true, deletedAt: true, status: true } } },
        orderBy: { createdAt: "asc" },
      }),
    );
    return rows
      .filter((row) => !row.tenant.deletedAt && row.tenant.status === "active")
      .map((row) => ({
        id: row.id,
        userId: row.userId,
        tenantId: row.tenantId,
        role: row.role,
        createdAt: row.createdAt,
        tenantName: row.tenant.name,
        tenantSlug: row.tenant.slug,
      }));
  }

  async switchTenant(principal: AuthenticatedPrincipal, input: unknown): Promise<AuthTokenResponse> {
    const data = switchTenantSchema.parse(input);
    const membership = await this.prisma.withIdentityLookup((tx) =>
      tx.tenantMembership.findUnique({
        where: { userId_tenantId: { userId: principal.userId, tenantId: data.tenantId } },
        include: { tenant: true, user: true },
      }),
    );
    if (!membership || membership.tenant.deletedAt) {
      throw new AppError("forbidden", "no membership in tenant");
    }
    assertTenantAccessible(membership.tenant);
    await this.prisma.withTenant(data.tenantId, (tx) =>
      tx.auditEvent.create({
        data: {
          tenantId: data.tenantId,
          actorUserId: principal.userId,
          action: "auth.switch_tenant",
          entityType: "tenant",
          entityId: data.tenantId,
          metadata: { from: principal.tenantId, to: data.tenantId, role: membership.role },
        },
      }),
    );
    if (principal.jti) {
      await this.revokeJti(principal.jti, principal.userId, principal.tenantId);
    }
    return this.issueToken(membership.tenant, membership.user, membership.role);
  }

  async logout(principal: AuthenticatedPrincipal): Promise<void> {
    if (principal.authMethod === "jwt" && principal.jti) {
      await this.revokeJti(principal.jti, principal.userId, principal.tenantId);
    }
    await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.auditEvent.create({
        data: {
          tenantId: principal.tenantId,
          actorUserId: principal.userId,
          action: "auth.logout",
          entityType: "user",
          entityId: principal.userId,
          metadata: { authMethod: principal.authMethod, jti: principal.jti ?? null },
        },
      }),
    );
  }

  async acceptInvite(input: unknown, opts?: { clientIp?: string }): Promise<AuthTokenResponse> {
    const data = acceptInviteSchema.parse(input);
    await assertInviteAcceptThrottles(this.throttles, {
      ip: opts?.clientIp ?? "0.0.0.0",
      token: data.token,
    });
    const pepper = this.config.get("OMNIVIGIL_API_KEY_PEPPER", { infer: true });
    const inviteTokenHash = hashApiKey(data.token, pepper);
    const user = await this.prisma.withIdentityLookup((tx) =>
      tx.user.findFirst({
        where: { inviteTokenHash, deletedAt: null, status: "invited" },
      }),
    );
    if (!user) {
      throw new AppError("unauthorized", "invalid or expired invite");
    }
    if (user.inviteExpiresAt && user.inviteExpiresAt.getTime() < Date.now()) {
      throw new AppError("unauthorized", "invalid or expired invite");
    }
    const passwordHash = await hashPassword(data.password);
    const updated = await this.prisma.withTenant(user.tenantId, async (tx) => {
      const row = await tx.user.update({
        where: { id: user.id },
        data: {
          name: data.name,
          passwordHash,
          status: "active",
          inviteTokenHash: null,
          inviteExpiresAt: null,
          updatedBy: user.id,
        },
      });
      await tx.auditEvent.create({
        data: {
          tenantId: user.tenantId,
          actorUserId: user.id,
          action: "member.accepted",
          entityType: "user",
          entityId: user.id,
          metadata: { email: user.email },
        },
      });
      return row;
    });
    const issued = await this.issueSessionForExistingUser(updated);
    return issued;
  }

  private async authenticateJwt(token: string): Promise<AuthenticatedPrincipal> {
    try {
      const raw = await this.jwt.verifyAsync<Record<string, unknown>>(token, {
        algorithms: ["HS256"],
        issuer: this.config.get("OMNIVIGIL_JWT_ISSUER", { infer: true }),
        audience: this.config.get("OMNIVIGIL_JWT_AUDIENCE", { infer: true }),
      });
      const claims = parseAccessTokenPayload(raw);
      const revoked = await this.prisma.withTenant(claims.tid, (tx) =>
        tx.sessionRevocation.findUnique({ where: { jti: claims.jti } }),
      );
      if (revoked) {
        throw new AppError("session_revoked", "session_revoked");
      }
      const user = await this.prisma.withTenant(claims.tid, (tx) =>
        tx.user.findFirst({
          where: { id: claims.sub, deletedAt: null },
        }),
      );
      if (!user) {
        throw new AppError("unauthorized", "invalid token");
      }
      if (user.status === "invited") {
        throw new AppError("unauthorized", "invite not accepted");
      }
      const membership = await this.prisma.withTenant(claims.tid, (tx) =>
        tx.tenantMembership.findUnique({
          where: { userId_tenantId: { userId: user.id, tenantId: claims.tid } },
        }),
      );
      if (!membership) {
        throw new AppError("unauthorized", "invalid token");
      }
      const tenant = await this.prisma.tenant.findFirst({
        where: { id: membership.tenantId, deletedAt: null },
      });
      assertTenantAccessible(tenant);
      const principal = {
        ...toPrincipal(
          { ...user, tenantId: membership.tenantId, role: membership.role },
          "jwt",
        ),
        jti: claims.jti,
      };
      if (!principalMatchesToken(claims, principal)) {
        throw new AppError("unauthorized", "token principal mismatch");
      }
      return principal;
    } catch (error) {
      if (error instanceof AppError) {
        throw error;
      }
      throw new AppError("unauthorized", "invalid token");
    }
  }

  private async authenticateApiKey(raw: string): Promise<AuthenticatedPrincipal> {
    const keyHash = hashApiKey(raw, this.config.get("OMNIVIGIL_API_KEY_PEPPER", { infer: true }));
    const now = new Date();
    const key = await this.prisma.withIdentityLookup((tx) =>
      tx.apiKey.findFirst({
        where: { keyHash, revokedAt: null },
        include: { user: true, tenant: true },
      }),
    );
    if (!key || key.user.deletedAt || key.tenant.deletedAt) {
      throw new AppError("unauthorized", "invalid api key");
    }
    assertTenantAccessible(key.tenant);
    if (key.expiresAt && key.expiresAt <= now) {
      throw new AppError("unauthorized", "api key expired");
    }
    const membership = await this.prisma.withTenant(key.tenantId, (tx) =>
      tx.tenantMembership.findUnique({
        where: { userId_tenantId: { userId: key.userId, tenantId: key.tenantId } },
      }),
    );
    await this.prisma.withTenant(key.tenantId, (tx) =>
      tx.apiKey.update({
        where: { id: key.id },
        data: { lastUsedAt: now },
      }),
    );
    return toPrincipal(
      {
        ...key.user,
        tenantId: key.tenantId,
        role: membership?.role ?? key.user.role,
      },
      "api_key",
    );
  }

  private async issueToken(
    tenant: TenantRow,
    user: UserRow,
    role: UserRole = user.role,
  ): Promise<AuthTokenResponse> {
    const expiresIn = this.config.get("OMNIVIGIL_SESSION_TTL_SEC", { infer: true });
    const jti = randomUUID();
    const accessToken = await this.jwt.signAsync({
      sub: user.id,
      tid: tenant.id,
      tenant_id: tenant.id,
      jti,
      role,
      email: user.email,
      name: user.name,
    } satisfies JwtPayload);
    return {
      accessToken,
      tokenType: "Bearer",
      expiresIn,
      tenant: toTenant(tenant),
      user: { ...toUser(user), tenantId: tenant.id, role },
    };
  }

  /**
   * Sliding renewal: always issues a NEW jti and revokes the previous one (Postgres).
   * Persisting a single jti across renewals is not used — stolen cookies stay dead after renew.
   */
  async renewSession(
    principal: AuthenticatedPrincipal,
    previousJti?: string,
    previousExpSec?: number,
  ): Promise<AuthTokenResponse> {
    const tenant = await this.prisma.tenant.findFirst({
      where: { id: principal.tenantId, deletedAt: null },
    });
    assertTenantAccessible(tenant);
    const user = await this.prisma.withTenant(principal.tenantId, (tx) =>
      tx.user.findFirst({ where: { id: principal.userId, deletedAt: null } }),
    );
    if (!user) {
      throw new AppError("unauthorized", "invalid token");
    }
    if (previousJti) {
      await this.revokeJti(previousJti, principal.userId, principal.tenantId, previousExpSec);
    }
    return this.issueToken(tenant, user, principal.role);
  }

  private async revokeJti(
    jti: string,
    userId: string,
    tenantId: string,
    expSec?: number,
  ): Promise<void> {
    const ttlSec = this.config.get("OMNIVIGIL_SESSION_TTL_SEC", { infer: true });
    const expiresAt =
      typeof expSec === "number" && expSec > 0
        ? new Date(expSec * 1000)
        : new Date(Date.now() + ttlSec * 1000);
    await this.prisma.withTenant(tenantId, (tx) =>
      tx.sessionRevocation.upsert({
        where: { jti },
        create: { jti, userId, tenantId, expiresAt },
        update: { revokedAt: new Date(), expiresAt },
      }),
    );
  }

  /**
   * Verified iat/exp/jti for sliding renewal. Same signature + alg whitelist as authenticateJwt.
   * Never jwt.decode / alg=none.
   */
  async verifiedSessionTiming(
    token: string,
  ): Promise<{ iat?: number; exp?: number; jti?: string } | null> {
    try {
      const raw = await this.jwt.verifyAsync<Record<string, unknown>>(token, {
        algorithms: ["HS256"],
        issuer: this.config.get("OMNIVIGIL_JWT_ISSUER", { infer: true }),
        audience: this.config.get("OMNIVIGIL_JWT_AUDIENCE", { infer: true }),
      });
      return {
        iat: typeof raw.iat === "number" ? raw.iat : undefined,
        exp: typeof raw.exp === "number" ? raw.exp : undefined,
        jti: typeof raw.jti === "string" ? raw.jti : undefined,
      };
    } catch {
      return null;
    }
  }
}

