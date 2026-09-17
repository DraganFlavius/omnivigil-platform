import { afterEach, describe, expect, it } from "vitest";
import { AppError } from "@omnivigil/core";
import { engineChildEnv } from "@omnivigil/sandbox";
import { encryptSecret } from "../common/crypto";
import { listEngineChildEnvKeys } from "../modules/scans/engine-child-run";
import { signIngestBody } from "../modules/ingest/ingest-hmac";
import { resetIngestKeyRateForTests } from "../modules/ingest/ingest-rate";
import { resetIngestReplayForTests } from "../modules/ingest/ingest-replay";
import { IngestService } from "../modules/ingest/ingest.service";

const tenantA = "11111111-1111-4111-8111-111111111111";
const tenantB = "99999999-9999-4999-8999-999999999999";
const userA = "22222222-2222-4222-8222-222222222222";
const scanA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const scanB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const projectA = "33333333-3333-4333-8333-333333333333";
const projectB = "77777777-7777-4777-8777-777777777777";
const assetA = "44444444-4444-4444-8444-444444444444";
const assetB = "88888888-8888-4888-8888-888888888888";
const pepper = "ingest-pepper-must-be-at-least-32b";
const secret = "ovk_testsecret_testsecret_testsecre";
const prefix = secret.slice(0, 16);
const location = { kind: "source" as const, filePath: "src/config.ts", startLine: 4, endLine: 4 };

afterEach(() => {
  resetIngestReplayForTests();
  resetIngestKeyRateForTests();
});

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

function mockTwoTenants() {
  const keys: Array<Record<string, unknown>> = [
    {
      id: "55555555-5555-4555-8555-555555555555",
      tenantId: tenantA,
      name: "ci",
      keyPrefix: prefix,
      secretHash: encryptSecret(secret, pepper),
      scopes: ["finding:ingest"],
      createdBy: userA,
      createdAt: new Date(),
      lastUsedAt: null,
      revokedAt: null,
    },
  ];
  const findings: Array<Record<string, unknown>> = [];
  const scans = new Map([
    [scanA, { id: scanA, tenantId: tenantA, projectId: projectA, assetId: assetA, status: "running" }],
    [scanB, { id: scanB, tenantId: tenantB, projectId: projectB, assetId: assetB, status: "completed" }],
  ]);
  const assets = new Map([
    [assetA, { id: assetA, type: "web_app", chainId: null, address: null, tenantId: tenantA }],
    [assetB, { id: assetB, type: "web_app", chainId: null, address: null, tenantId: tenantB }],
  ]);
  const tx = {
    ingestKey: {
      findFirst: async ({ where }: { where: { keyPrefix?: string; revokedAt?: null } }) =>
        keys.find((k) => k.keyPrefix === where.keyPrefix && k.revokedAt == null) ?? null,
      update: async ({ where, data }: { where: { id: string }; data: Record<string, unknown> }) => {
        const row = keys.find((k) => k.id === where.id);
        if (row) Object.assign(row, data);
        return row;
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
      findFirst: async ({ where }: { where: { id: string; tenantId: string } }) => {
        const row = assets.get(where.id);
        if (!row || row.tenantId !== where.tenantId) return null;
        return row;
      },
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
        return row;
      },
    },
    auditEvent: { create: async () => ({}) },
  };
  const prisma = {
    withTenant: async (_tid: string, fn: (inner: typeof tx) => Promise<unknown>) => fn(tx),
    withIdentityLookup: async (fn: (inner: typeof tx) => Promise<unknown>) => fn(tx),
  };
  return { prisma, findings };
}

describe("adversary ingest and child env", () => {
  it("5. HMAC ingest key of A + scanId of B → 404/403 and no row in A or B", async () => {
    const { prisma, findings } = mockTwoTenants();
    const service = new IngestService(prisma as never, { get: () => pepper } as never);
    const ts = String(Math.floor(Date.now() / 1000));
    const rawBody = JSON.stringify(findingBody(scanB));
    try {
      await service.ingestFindings({
        ingestKeyHeader: prefix,
        timestampHeader: ts,
        signatureHeader: signIngestBody(secret, ts, rawBody),
        rawBody,
      });
      throw new Error("expected foreign scanId to fail");
    } catch (error) {
      expect(error).toBeInstanceOf(AppError);
      const err = error as AppError;
      expect(["not_found", "forbidden"]).toContain(err.code);
      expect([403, 404]).toContain(err.httpStatus);
    }
    expect(findings).toHaveLength(0);
  });

  it("10. Ingest body with tenantId=B and key of A persists only under A", async () => {
    const { prisma, findings } = mockTwoTenants();
    const service = new IngestService(prisma as never, { get: () => pepper } as never);
    const ts = String(Math.floor(Date.now() / 1000));
    const rawBody = JSON.stringify(findingBody(scanA, { tenantId: tenantB }));
    await service.ingestFindings({
      ingestKeyHeader: prefix,
      timestampHeader: ts,
      signatureHeader: signIngestBody(secret, ts, rawBody),
      rawBody,
    });
    expect(findings).toHaveLength(1);
    expect(findings[0]?.tenantId).toBe(tenantA);
    expect(findings[0]?.tenantId).not.toBe(tenantB);
  });

  it("11. Replay of the same timestamp + body + key within 10 minutes is 401/409", async () => {
    const { prisma, findings } = mockTwoTenants();
    const service = new IngestService(prisma as never, { get: () => pepper } as never);
    const ts = String(Math.floor(Date.now() / 1000));
    const rawBody = JSON.stringify(findingBody(scanA));
    const headers = {
      ingestKeyHeader: prefix,
      timestampHeader: ts,
      signatureHeader: signIngestBody(secret, ts, rawBody),
      rawBody,
    };
    const first = await service.ingestFindings(headers);
    expect(first.accepted).toBe(1);
    expect(findings).toHaveLength(1);
    try {
      await service.ingestFindings(headers);
      throw new Error("expected replay rejection");
    } catch (error) {
      expect(error).toBeInstanceOf(AppError);
      const err = error as AppError;
      expect(["unauthorized", "conflict"]).toContain(err.code);
      expect([401, 409]).toContain(err.httpStatus);
    }
    expect(findings).toHaveLength(1);
  });

  it("12. engine-child env listing has no DATABASE_URL, JWT, pepper, or envelope key", () => {
    const previous = {
      DATABASE_URL: process.env.DATABASE_URL,
      OMNIVIGIL_JWT_SECRET: process.env.OMNIVIGIL_JWT_SECRET,
      OMNIVIGIL_API_KEY_PEPPER: process.env.OMNIVIGIL_API_KEY_PEPPER,
      OMNIVIGIL_EVIDENCE_HMAC_KEY: process.env.OMNIVIGIL_EVIDENCE_HMAC_KEY,
    };
    try {
      process.env.DATABASE_URL = "postgresql://omnivigil:omnivigil@localhost:5433/omnivigil";
      process.env.OMNIVIGIL_JWT_SECRET = "e2e-jwt-secret-must-be-at-least-32b";
      process.env.OMNIVIGIL_API_KEY_PEPPER = "e2e-pepper-secret-must-be-32bytes";
      process.env.OMNIVIGIL_EVIDENCE_HMAC_KEY = "envelope-hmac-key-must-be-32bytes";
      const env = engineChildEnv("/tmp/ov-job");
      const keys = listEngineChildEnvKeys(env);
      expect(keys).not.toContain("DATABASE_URL");
      expect(keys).not.toContain("OMNIVIGIL_JWT_SECRET");
      expect(keys).not.toContain("OMNIVIGIL_API_KEY_PEPPER");
      expect(keys).not.toContain("OMNIVIGIL_EVIDENCE_HMAC_KEY");
      expect(env.DATABASE_URL).toBeUndefined();
      expect(env.OMNIVIGIL_JWT_SECRET).toBeUndefined();
      expect(env.OMNIVIGIL_API_KEY_PEPPER).toBeUndefined();
      expect(env.OMNIVIGIL_EVIDENCE_HMAC_KEY).toBeUndefined();
      expect(keys.some((key) => /jwt|pepper|database_url|hmac|envelope/i.test(key))).toBe(false);
    } finally {
      for (const [key, value] of Object.entries(previous)) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
    }
  });
});
