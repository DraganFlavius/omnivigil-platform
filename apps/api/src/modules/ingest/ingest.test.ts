import { randomBytes } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import { AppError } from "@omnivigil/core";
import { fingerprintFromFindingParts } from "@omnivigil/core";
import { encryptSecret } from "../../common/crypto";
import { PERMISSION_KEY } from "../../common/require-permission.decorator";
import { ROLES_KEY } from "../../common/roles.decorator";
import { PermissionsGuard } from "../../common/permissions.guard";
import { assertProductionIdentity } from "../../config/production-guard";
import type { AuthenticatedPrincipal } from "@omnivigil/core";
import { IngestKeysController } from "./ingest-keys.controller";
import { IngestService } from "./ingest.service";
import { signIngestBody } from "./ingest-hmac";
import { resetIngestKeyRateForTests } from "./ingest-rate";
import { uniqueViolationForTests } from "./ingest-replay";
import { sanitizeIngestEvidence } from "./ingest-sanitize";

const tenantId = "11111111-1111-4111-8111-111111111111";
const otherTenant = "99999999-9999-4999-8999-999999999999";
const userId = "22222222-2222-4222-8222-222222222222";
const scanA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const scanB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const projectId = "33333333-3333-4333-8333-333333333333";
const assetId = "44444444-4444-4444-8444-444444444444";
const pepper = "ingest-pepper-must-be-at-least-32b";

const owner: AuthenticatedPrincipal = {
  userId,
  tenantId,
  email: "owner@example.com",
  name: "Owner",
  role: "owner",
  authMethod: "jwt",
};
const analyst: AuthenticatedPrincipal = { ...owner, role: "analyst", email: "a@example.com" };

const location = { kind: "source" as const, filePath: "src/config.ts", startLine: 4, endLine: 4 };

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

afterEach(() => {
  resetIngestKeyRateForTests();
});

function mockWorld() {
  const keys: Array<Record<string, unknown>> = [];
  const findings: Array<Record<string, unknown>> = [];
  const replayRows = new Set<string>();
  const scans = new Map([
    [
      scanA,
      { id: scanA, tenantId, projectId, assetId, status: "running" },
    ],
    [
      scanB,
      { id: scanB, tenantId, projectId, assetId, status: "queued" },
    ],
  ]);
  const asset = { id: assetId, type: "web_app", chainId: null, address: null, tenantId };
  const tx = {
    ingestKey: {
      create: async ({ data }: { data: Record<string, unknown> }) => {
        const row = { id: "55555555-5555-4555-8555-555555555555", lastUsedAt: null, revokedAt: null, createdAt: new Date(), ...data };
        keys.push(row);
        return row;
      },
      findMany: async () => keys.filter((k) => k.tenantId === tenantId),
      findFirst: async ({ where }: { where: { keyPrefix?: string; revokedAt?: null } }) =>
        keys.find((k) => k.keyPrefix === where.keyPrefix && k.revokedAt == null) ?? null,
      update: async ({ where, data }: { where: { id: string }; data: Record<string, unknown> }) => {
        const row = keys.find((k) => k.id === where.id);
        if (row) Object.assign(row, data);
        return row;
      },
      updateMany: async ({ where, data }: { where: { id: string; revokedAt: null }; data: Record<string, unknown> }) => {
        const row = keys.find((k) => k.id === where.id && k.revokedAt == null);
        if (!row) return { count: 0 };
        Object.assign(row, data);
        return { count: 1 };
      },
    },
    scan: {
      findFirst: async ({ where }: { where: { id: string; tenantId: string } }) => {
        const row = scans.get(where.id);
        if (!row || row.tenantId !== where.tenantId) return null;
        return row;
      },
    },
    asset: {
      findFirst: async ({ where }: { where: { id: string; tenantId: string } }) =>
        asset.id === where.id && asset.tenantId === where.tenantId ? asset : null,
    },
    finding: {
      findFirst: async ({ where }: { where: { tenantId: string; fingerprint: string } }) =>
        findings.find((f) => f.tenantId === where.tenantId && f.fingerprint === where.fingerprint) ?? null,
      create: async ({ data }: { data: Record<string, unknown> }) => {
        const row = { id: `f-${findings.length + 1}`, consensusCount: 1, enginesAgreeing: [], evidence: {}, ...data };
        findings.push(row);
        return row;
      },
      update: async ({ where, data }: { where: { id: string }; data: Record<string, unknown> }) => {
        const row = findings.find((f) => f.id === where.id);
        if (!row) throw new Error("missing");
        Object.assign(row, data);
        if (typeof data.consensusCount === "number") row.consensusCount = data.consensusCount;
        return row;
      },
    },
    auditEvent: { create: async () => ({}) },
  };
  const prisma = {
    $executeRaw: async () => undefined,
    ingestReplay: {
      create: async ({ data }: { data: { keyId: string; ts: bigint; bodyHash: string } }) => {
        const k = `${data.keyId}:${data.ts.toString()}:${data.bodyHash}`;
        if (replayRows.has(k)) throw uniqueViolationForTests();
        replayRows.add(k);
        return data;
      },
    },
    withTenant: async (_tid: string, fn: (inner: typeof tx) => Promise<unknown>) => fn(tx),
    withIdentityLookup: async (fn: (inner: typeof tx) => Promise<unknown>) => fn(tx),
    tenant: {
      findFirst: async () => ({ status: "active", suspendedAt: null, deletedAt: null }),
    },
    keys,
    findings,
  };
  return { prisma, keys, findings };
}

function findingBody(scanId: string, extras: Record<string, unknown> = {}) {
  return {
    scanId,
    ...extras,
    findings: [
      {
        detectorId: "xss-innerhtml",
        detectorVersion: "1",
        fingerprint: "a".repeat(16),
        severity: "high",
        confidence: 80,
        engine: "traditional",
        location,
        title: "innerHTML assignment",
        description: "Untrusted HTML sink.",
        recommendation: "Use textContent.",
      },
    ],
  };
}

describe("ingest keys", () => {
  it("Create ingest key → secret once; GET omits raw", async () => {
    const { prisma } = mockWorld();
    const service = new IngestService(prisma as never, { get: () => pepper } as never);
    const created = await service.createKey(owner, { name: "ci" });
    expect(created.secret.startsWith("ovk_")).toBe(true);
    expect(created.keyPrefix.startsWith("ovk_")).toBe(true);
    const listed = await service.listKeys(owner);
    expect(listed).toHaveLength(1);
    expect(listed[0]).not.toHaveProperty("secret");
    expect(listed[0]).not.toHaveProperty("secretHash");
    expect(JSON.stringify(listed)).not.toContain(created.secret);
  });

  it("Analyst cannot create ingest keys", () => {
    expect(Reflect.getMetadata(PERMISSION_KEY, IngestKeysController.prototype.create)).toBe("finding:ingest");
    expect(Reflect.getMetadata(ROLES_KEY, IngestKeysController.prototype.create)).toEqual(["owner", "admin"]);
    const guard = new PermissionsGuard(reflector("finding:ingest"));
    expect(() => guard.canActivate(context(analyst))).toThrow();
    expect(guard.canActivate(context(owner))).toBe(true);
  });
});

describe("HMAC ingest persist", () => {
  it("valid HMAC + existing scan upserts; second fingerprint updates lastSeenScanId", async () => {
    const { prisma, findings } = mockWorld();
    const secret = "ovk_testsecret_testsecret_testsecre";
    const prefix = secret.slice(0, 16);
    prisma.keys.push({
      id: "55555555-5555-4555-8555-555555555555",
      tenantId,
      name: "ci",
      keyPrefix: prefix,
      secretHash: encryptSecret(secret, pepper),
      scopes: ["finding:ingest"],
      createdBy: userId,
      createdAt: new Date(),
      lastUsedAt: null,
      revokedAt: null,
    });
    const service = new IngestService(prisma as never, { get: () => pepper } as never);
    const ts1 = String(Math.floor(Date.now() / 1000));
    const body1 = JSON.stringify(findingBody(scanA));
    const first = await service.ingestFindings({
      ingestKeyHeader: prefix,
      timestampHeader: ts1,
      signatureHeader: signIngestBody(secret, ts1, body1),
      rawBody: body1,
    });
    expect(first.accepted).toBe(1);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.lastSeenScanId).toBe(scanA);
    const ts2 = String(Math.floor(Date.now() / 1000) + 1);
    const body2 = JSON.stringify(findingBody(scanB));
    const second = await service.ingestFindings({
      ingestKeyHeader: prefix,
      timestampHeader: ts2,
      signatureHeader: signIngestBody(secret, ts2, body2),
      rawBody: body2,
    });
    expect(second.accepted).toBe(1);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.lastSeenScanId).toBe(scanB);
    expect(findings[0]?.consensusCount).toBe(2);
    const expectedFp = fingerprintFromFindingParts({
      detectorId: "xss-innerhtml",
      location,
      assetId,
    });
    expect(findings[0]?.fingerprint).toBe(expectedFp);
  });

  it("Wrong HMAC → 401. Skewed timestamp → 401", async () => {
    const { prisma } = mockWorld();
    const secret = "ovk_testsecret_testsecret_testsecre";
    const prefix = secret.slice(0, 16);
    prisma.keys.push({
      id: "55555555-5555-4555-8555-555555555555",
      tenantId,
      name: "ci",
      keyPrefix: prefix,
      secretHash: encryptSecret(secret, pepper),
      scopes: ["finding:ingest"],
      createdBy: userId,
      createdAt: new Date(),
      lastUsedAt: null,
      revokedAt: null,
    });
    const service = new IngestService(prisma as never, { get: () => pepper } as never);
    const ts = String(Math.floor(Date.now() / 1000));
    const body = JSON.stringify(findingBody(scanA));
    await expect(
      service.ingestFindings({
        ingestKeyHeader: prefix,
        timestampHeader: ts,
        signatureHeader: "00".repeat(32),
        rawBody: body,
      }),
    ).rejects.toMatchObject({ code: "unauthorized" });
    await expect(
      service.ingestFindings({
        ingestKeyHeader: prefix,
        timestampHeader: String(Math.floor(Date.now() / 1000) - 400),
        signatureHeader: signIngestBody(secret, String(Math.floor(Date.now() / 1000) - 400), body),
        rawBody: body,
      }),
    ).rejects.toMatchObject({ code: "unauthorized", message: "ingest timestamp skew" });
  });

  it("Body tenantId is ignored; finding lands in the key's tenant", async () => {
    const { prisma, findings } = mockWorld();
    const secret = "ovk_testsecret_testsecret_testsecre";
    const prefix = secret.slice(0, 16);
    prisma.keys.push({
      id: "55555555-5555-4555-8555-555555555555",
      tenantId,
      name: "ci",
      keyPrefix: prefix,
      secretHash: encryptSecret(secret, pepper),
      scopes: ["finding:ingest"],
      createdBy: userId,
      createdAt: new Date(),
      lastUsedAt: null,
      revokedAt: null,
    });
    const service = new IngestService(prisma as never, { get: () => pepper } as never);
    const ts = String(Math.floor(Date.now() / 1000));
    const body = JSON.stringify(findingBody(scanA, { tenantId: otherTenant }));
    await service.ingestFindings({
      ingestKeyHeader: prefix,
      timestampHeader: ts,
      signatureHeader: signIngestBody(secret, ts, body),
      rawBody: body,
    });
    expect(findings[0]?.tenantId).toBe(tenantId);
    expect(findings[0]?.tenantId).not.toBe(otherTenant);
  });
});

describe("ingest sanitization", () => {
  it("strips evidence.snippet for secrets-hardcoded", () => {
    const evidence = sanitizeIngestEvidence("secrets-hardcoded", { snippet: "AKIAIOSFODNN7EXAMPLE" });
    expect(evidence.snippet).toBeUndefined();
    expect(JSON.stringify(evidence)).not.toContain("AKIA");
  });
});

describe("Prompt 18 production guard", () => {
  it("still throws on production user=postgres", () => {
    expect(() =>
      assertProductionIdentity({
        nodeEnv: "production",
        databaseUrl: "postgresql://postgres:postgres@localhost:5432/omnivigil",
        jwtSecret: randomBytes(32).toString("hex"),
        apiKeyPepper: randomBytes(32).toString("hex"),
      }),
    ).toThrow(AppError);
  });
});
