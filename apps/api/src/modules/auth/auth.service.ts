import { Injectable } from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import { JwtService } from "@nestjs/jwt";
import {
  API_KEY_PREFIX,
  AppError,
  createApiKeySchema,
  createTenantSchema,
  loginSchema,
  oidcLoginSchema,
  type AuthenticatedPrincipal,
  type SsoConfig,
  type Tenant,
  type User,
} from "@omnivigil/core";
import { assertSsoConfig, readJwtPayload, validateOidcClaims } from "@omnivigil/orchestrator";
import type { Tenant as TenantRow, User as UserRow } from "@prisma/client";
import type { Env } from "../../config/env";
import { generateApiKey, hashApiKey, hashPassword, looksLikeApiKey, verifyPassword } from "../../common/crypto";
import { parseAccessTokenPayload, principalMatchesToken } from "../../common/access-token";
import { randomBytes } from "node:crypto";
import { isUniqueViolation } from "../../common/http";
import { toPrincipal, toTenant, toUser } from "../../common/mappers";
import { PrismaService } from "../../prisma/prisma.service";

interface JwtPayload {
  sub: string;
  tid: string;
  tenant_id: string;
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
  constructor(
    private readonly prisma: PrismaService,
    private readonly jwt: JwtService,
    private readonly config: ConfigService<Env, true>,
  ) {}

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
        const user = await tx.user.create({
          data: {
            tenantId: tenant.id,
            email: data.ownerEmail.toLowerCase(),
            name: data.ownerName,
            role: "owner",
            passwordHash,
            createdBy: null,
          },
        });
        await tx.tenant.update({
          where: { id: tenant.id },
          data: { createdBy: user.id, updatedBy: user.id },
        });
        return { tenant, user };
      });

      return this.issueToken(created.tenant, created.user);
    } catch (error) {
      if (isUniqueViolation(error)) {
        throw new AppError("conflict", "tenant slug or owner email already exists");
      }
      throw error;
    }
  }

  async login(input: unknown): Promise<AuthTokenResponse> {
    const data = loginSchema.parse(input);
    const user = await this.prisma.user.findFirst({
      where: { email: data.email.toLowerCase(), deletedAt: null },
    });
    if (!user || !(await verifyPassword(data.password, user.passwordHash))) {
      throw new AppError("unauthorized", "invalid credentials");
    }
    const tenant = await this.prisma.tenant.findFirst({
      where: { id: user.tenantId, deletedAt: null },
    });
    if (!tenant || tenant.status !== "active") {
      throw new AppError("forbidden", "tenant is not active");
    }
    return this.issueToken(tenant, user);
  }

  async loginOidc(input: unknown): Promise<AuthTokenResponse> {
    const data = oidcLoginSchema.parse(input);
    const tenant = await this.prisma.tenant.findFirst({
      where: { slug: data.tenantSlug, deletedAt: null },
    });
    if (!tenant || tenant.status !== "active") {
      throw new AppError("forbidden", "tenant is not active");
    }
    const sso = (tenant.ssoConfig as SsoConfig | null) ?? { provider: "none" };
    assertSsoConfig(sso);
    const payload = readJwtPayload(data.idToken);
    validateOidcClaims(payload, sso);
    const emailRaw = payload.email ?? payload.preferred_username;
    if (typeof emailRaw !== "string" || !emailRaw.includes("@")) {
      throw new AppError("unauthorized", "oidc token is missing an email claim");
    }
    const email = emailRaw.toLowerCase();
    let user = await this.prisma.user.findFirst({
      where: { tenantId: tenant.id, email, deletedAt: null },
    });
    if (!user) {
      const passwordHash = await hashPassword(`oidc:${randomBytes(32).toString("hex")}`);
      user = await this.prisma.user.create({
        data: {
          tenantId: tenant.id,
          email,
          name: typeof payload.name === "string" ? payload.name.slice(0, 120) : email,
          role: "viewer",
          passwordHash,
        },
      });
    }
    await this.prisma.withTenant(tenant.id, (tx) =>
      tx.auditEvent.create({
        data: {
          tenantId: tenant.id,
          actorUserId: user!.id,
          action: "sso.login",
          entityType: "user",
          entityId: user!.id,
          metadata: { provider: "oidc" },
        },
      }),
    );
    const issued = await this.issueToken(tenant, user);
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

  private async authenticateJwt(token: string): Promise<AuthenticatedPrincipal> {
    try {
      const raw = await this.jwt.verifyAsync<Record<string, unknown>>(token, {
        algorithms: ["HS256"],
        issuer: this.config.get("OMNIVIGIL_JWT_ISSUER", { infer: true }),
        audience: this.config.get("OMNIVIGIL_JWT_AUDIENCE", { infer: true }),
      });
      const claims = parseAccessTokenPayload(raw);
      const user = await this.prisma.user.findFirst({
        where: { id: claims.sub, tenantId: claims.tid, deletedAt: null },
      });
      if (!user) {
        throw new AppError("unauthorized", "invalid token");
      }
      const tenant = await this.prisma.tenant.findFirst({
        where: { id: user.tenantId, deletedAt: null, status: "active" },
      });
      if (!tenant) {
        throw new AppError("forbidden", "tenant is not active");
      }
      const principal = toPrincipal(user, "jwt");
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
    const key = await this.prisma.apiKey.findFirst({
      where: { keyHash, revokedAt: null },
      include: { user: true, tenant: true },
    });
    if (!key || key.user.deletedAt || key.tenant.deletedAt || key.tenant.status !== "active") {
      throw new AppError("unauthorized", "invalid api key");
    }
    if (key.expiresAt && key.expiresAt <= now) {
      throw new AppError("unauthorized", "api key expired");
    }
    await this.prisma.apiKey.update({
      where: { id: key.id },
      data: { lastUsedAt: now },
    });
    return toPrincipal(key.user, "api_key");
  }

  private async issueToken(tenant: TenantRow, user: UserRow): Promise<AuthTokenResponse> {
    const expiresIn = this.config.get("OMNIVIGIL_JWT_TTL_SECONDS", { infer: true });
    const accessToken = await this.jwt.signAsync({
      sub: user.id,
      tid: tenant.id,
      tenant_id: tenant.id,
      role: user.role,
      email: user.email,
      name: user.name,
    } satisfies JwtPayload);
    return {
      accessToken,
      tokenType: "Bearer",
      expiresIn,
      tenant: toTenant(tenant),
      user: toUser(user),
    };
  }
}
