import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { JwtService } from "@nestjs/jwt";
import {
  AppError,
  canonicalJson,
  looksLikeLiveIngestSecret,
  REQUIRED_AUDIT_ACTIONS,
  type AuthenticatedPrincipal,
} from "@omnivigil/core";
import { hashPassword } from "../../common/crypto";
import { PERMISSION_KEY } from "../../common/require-permission.decorator";
import { PermissionsGuard } from "../../common/permissions.guard";
import { AuthService } from "../auth/auth.service";
import { AuditController } from "./audit.controller";
import { AuditService } from "./audit.service";

const tenantId = "11111111-1111-4111-8111-111111111111";
const userId = "22222222-2222-4222-8222-222222222222";
const jwtSecret = "audit-export-jwt-secret-32bytesok";
const pepper = "audit-export-pepper-must-be-32b";

const owner: AuthenticatedPrincipal = {
  userId,
  tenantId,
  email: "owner@example.com",
  name: "Owner",
  role: "owner",
  authMethod: "jwt",
};
const analyst: AuthenticatedPrincipal = { ...owner, role: "analyst", email: "a@example.com" };

function reflector(permission: string | undefined) {
  return { getAllAndOverride: () => permission } as never;
}
function context(user: AuthenticatedPrincipal) {
  return {
    getHandler: () => ({}),
    getClass: () => ({}),
    switchToHttp: () => ({ getRequest: () => ({ user }) }),
  } as never;
}

const srcRoot = join(process.cwd(), "src");

function walk(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) out.push(...walk(full));
    else if (full.endsWith(".ts")) out.push(full);
  }
  return out;
}

function assertNoSecretFields(value: unknown): void {
  if (Array.isArray(value)) {
    for (const item of value) assertNoSecretFields(item);
    return;
  }
  if (!value || typeof value !== "object") {
    expect(looksLikeLiveIngestSecret(value)).toBe(false);
    return;
  }
  for (const [key, child] of Object.entries(value)) {
    expect(key).not.toMatch(/secret|token|pepper|signature/i);
    expect(looksLikeLiveIngestSecret(child)).toBe(false);
    assertNoSecretFields(child);
  }
}

describe("audit completeness", () => {
  it("every required action is written by application code", () => {
    const files = walk(srcRoot).filter((file) => !file.endsWith(".test.ts"));
    const writers = files.filter((file) => readFileSync(file, "utf8").includes("auditEvent.create"));
    const blob = writers.map((file) => readFileSync(file, "utf8")).join("\n");
    for (const action of REQUIRED_AUDIT_ACTIONS) {
      expect(blob, action).toContain(`"${action}"`);
    }
  });

  it("application code does not UPDATE or DELETE audit_events", () => {
    const offenders: string[] = [];
    for (const file of walk(srcRoot).filter((path) => !path.endsWith(".test.ts"))) {
      const text = readFileSync(file, "utf8");
      if (/auditEvent\.(update|updateMany|delete|deleteMany)\b/.test(text)) {
        offenders.push(file.replace(srcRoot, "src"));
      }
    }
    expect(offenders).toEqual([]);
  });
});

describe("auth.login.password", () => {
  it("password login inserts auth.login.password", async () => {
    const password = "correct-horse-battery";
    const now = new Date("2026-09-17T12:00:00.000Z");
    const user = {
      id: userId,
      tenantId,
      email: "owner@example.com",
      name: "Owner",
      role: "owner" as const,
      passwordHash: await hashPassword(password),
      createdAt: now,
      updatedAt: now,
      createdBy: null,
      updatedBy: null,
      deletedAt: null,
    };
    const tenant = {
      id: tenantId,
      name: "Acme",
      slug: "acme",
      status: "active" as const,
      retentionDays: 365,
      ssoConfig: null,
      createdAt: now,
      updatedAt: now,
      createdBy: userId,
      updatedBy: userId,
      deletedAt: null,
    };
    const audits: Array<{ action: string }> = [];
    const prisma = {
      withIdentityLookup: async (fn: (tx: unknown) => unknown) =>
        fn({ user: { findFirst: async () => user } }),
      tenant: { findFirst: async () => tenant },
      withTenant: async (_tid: string, fn: (tx: unknown) => unknown) =>
        fn({
          tenantMembership: {
            findUnique: async () => ({ userId, tenantId, role: "owner" }),
          },
          auditEvent: {
            create: async ({ data }: { data: { action: string } }) => {
              audits.push(data);
              return data;
            },
          },
        }),
    };
    const jwt = new JwtService({
      secret: jwtSecret,
      signOptions: { algorithm: "HS256", issuer: "omnivigil", audience: "omnivigil-api", expiresIn: 900 },
    });
    const config = {
      get: (key: string) =>
        ({
          OMNIVIGIL_SESSION_TTL_SEC: 900,
          OMNIVIGIL_JWT_SECRET: jwtSecret,
          OMNIVIGIL_JWT_ISSUER: "omnivigil",
          OMNIVIGIL_JWT_AUDIENCE: "omnivigil-api",
          OMNIVIGIL_API_KEY_PEPPER: pepper,
        })[key],
    };
    const service = new AuthService(prisma as never, jwt, config as never);
    await service.login({ email: user.email, password });
    expect(audits.map((row) => row.action)).toContain("auth.login.password");
  });
});

describe("GET /v1/audit/export", () => {
  it("analyst is 403; owner 200 includes checksum and no secret fields", async () => {
    expect(Reflect.getMetadata(PERMISSION_KEY, AuditController.prototype.export)).toBe("audit:read");
    const guard = new PermissionsGuard(reflector("audit:read"));
    expect(() => guard.canActivate(context(analyst))).toThrow();
    expect(guard.canActivate(context(owner))).toBe(true);

    const createdAt = new Date("2026-09-10T00:00:00.000Z");
    const row = {
      id: "33333333-3333-4333-8333-333333333333",
      tenantId,
      actorUserId: userId,
      action: "auth.login.password",
      entityType: "user",
      entityId: userId,
      metadata: {
        method: "password",
        secret: "whsec_should_not_export",
        token: "jwt.raw",
        pepper: "p".repeat(32),
        signature: "deadbeef",
        keyPrefix: "ovk_abcdefghij",
        leaked: `ovk_${"b".repeat(40)}`,
      },
      createdAt,
    };
    const prisma = {
      withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
        fn({
          auditEvent: {
            findMany: async () => [row],
          },
        } as never),
    };
    const service = new AuditService(prisma as never);
    const page = await service.export(owner, {
      from: "2026-08-20T00:00:00.000Z",
      to: "2026-09-17T00:00:00.000Z",
    });
    expect(page.tenantId).toBe(tenantId);
    expect(page.items).toHaveLength(1);
    expect(page.sha256).toBe(createHash("sha256").update(canonicalJson(page.items), "utf8").digest("hex"));
    expect(page.sha256).toMatch(/^[a-f0-9]{64}$/);
    assertNoSecretFields(page.items);
    expect(page.items[0]?.metadata).toEqual({ method: "password", keyPrefix: "ovk_abcdefghij" });
  });

  it("window longer than 90 days is 422", async () => {
    const service = new AuditService({ withTenant: async () => [] } as never);
    try {
      await service.export(owner, { from: "2026-06-01T00:00:00.000Z", to: "2026-09-17T00:00:00.000Z" });
      expect.unreachable();
    } catch (error) {
      expect(error).toBeInstanceOf(AppError);
      expect((error as AppError).code).toBe("unprocessable");
      expect((error as AppError).httpStatus).toBe(422);
    }
  });
});

describe("audit-export runbook", () => {
  it("is at most 30 lines and records the DELETE revoke", () => {
    const text = readFileSync(join(process.cwd(), "../../docs/runbooks/audit-export.md"), "utf8");
    expect(text.trimEnd().split(/\r?\n/).length).toBeLessThanOrEqual(30);
    expect(text).toMatch(/REVOKE|revokes UPDATE and DELETE/i);
  });
});
