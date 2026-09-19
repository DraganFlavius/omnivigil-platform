import { afterEach, describe, expect, it } from "vitest";
import { AppError } from "@omnivigil/core";
import { encryptSecret } from "../../common/crypto";
import { IngestService } from "./ingest.service";
import { signIngestBody } from "./ingest-hmac";
import { claimIngestReplay, uniqueViolationForTests } from "./ingest-replay";
import { resetIngestKeyRateForTests } from "./ingest-rate";

const tenantId = "11111111-1111-4111-8111-111111111111";
const userId = "22222222-2222-4222-8222-222222222222";
const scanA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const projectId = "33333333-3333-4333-8333-333333333333";
const assetId = "44444444-4444-4444-8444-444444444444";
const keyId = "55555555-5555-4555-8555-555555555555";
const pepper = "ingest-pepper-must-be-at-least-32b";

const location = { kind: "source" as const, filePath: "src/config.ts", startLine: 4, endLine: 4 };

function findingBody(scanId: string) {
  return {
    scanId,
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

/** Dual-process simulation: shared unique store, no in-memory Map in the claim module. */
function sharedReplayPrisma() {
  const rows = new Set<string>();
  const store = {
    $executeRaw: async () => undefined,
    ingestReplay: {
      create: async ({ data }: { data: { keyId: string; ts: bigint; bodyHash: string } }) => {
        const k = `${data.keyId}:${data.ts.toString()}:${data.bodyHash}`;
        if (rows.has(k)) throw uniqueViolationForTests();
        rows.add(k);
        return data;
      },
    },
  };
  return { store, rows };
}

describe("claimIngestReplay (postgres unique)", () => {
  it("same key+ts+bodyHash twice → second is replayed (two sequential claims)", async () => {
    const a = sharedReplayPrisma();
    const b = { store: a.store }; // second "client" shares the unique store
    const opts = { keyId, ts: 1_700_000_000, bodyHash: "deadbeef".repeat(8) };
    expect(await claimIngestReplay(a.store, opts)).toBe(false);
    expect(await claimIngestReplay(b.store, opts)).toBe(true);
  });

  it("different bodyHash → accepted", async () => {
    const { store } = sharedReplayPrisma();
    const base = { keyId, ts: 1_700_000_001 };
    expect(await claimIngestReplay(store, { ...base, bodyHash: "a".repeat(64) })).toBe(false);
    expect(await claimIngestReplay(store, { ...base, bodyHash: "b".repeat(64) })).toBe(false);
  });
});

describe("ingestFindings replay via service", () => {
  afterEach(() => {
    resetIngestKeyRateForTests();
  });

  it("same key+ts+body twice → second unauthorized replay rejected", async () => {
    const { store } = sharedReplayPrisma();
    const secret = "ovk_testsecret_testsecret_testsecre";
    const prefix = secret.slice(0, 16);
    const keys = [
      {
        id: keyId,
        tenantId,
        name: "ci",
        keyPrefix: prefix,
        secretHash: encryptSecret(secret, pepper),
        scopes: ["finding:ingest"],
        createdBy: userId,
        createdAt: new Date(),
        lastUsedAt: null,
        revokedAt: null,
      },
    ];
    const findings: Array<Record<string, unknown>> = [];
    const tx = {
      ingestKey: {
        findFirst: async ({ where }: { where: { keyPrefix?: string } }) =>
          keys.find((k) => k.keyPrefix === where.keyPrefix && k.revokedAt == null) ?? null,
        update: async () => keys[0],
      },
      scan: {
        findFirst: async () => ({ id: scanA, tenantId, projectId, assetId, status: "running" }),
      },
      asset: {
        findFirst: async () => ({ id: assetId, type: "web_app", chainId: null, address: null }),
      },
      finding: {
        findFirst: async () => null,
        create: async ({ data }: { data: Record<string, unknown> }) => {
          const row = { id: `f-${findings.length + 1}`, consensusCount: 1, enginesAgreeing: [], evidence: {}, ...data };
          findings.push(row);
          return row;
        },
        update: async () => findings[0],
      },
      auditEvent: { create: async () => ({}) },
    };
    const prisma = {
      ...store,
      withTenant: async (_tid: string, fn: (inner: typeof tx) => Promise<unknown>) => fn(tx),
      withIdentityLookup: async (fn: (inner: typeof tx) => Promise<unknown>) => fn(tx),
      tenant: {
        findFirst: async () => ({ status: "active", suspendedAt: null, deletedAt: null }),
      },
    };
    const service = new IngestService(prisma as never, { get: () => pepper } as never);
    const ts = String(Math.floor(Date.now() / 1000));
    const body = JSON.stringify(findingBody(scanA));
    const sig = signIngestBody(secret, ts, body);
    const first = await service.ingestFindings({
      ingestKeyHeader: prefix,
      timestampHeader: ts,
      signatureHeader: sig,
      rawBody: body,
    });
    expect(first.accepted).toBe(1);
    await expect(
      service.ingestFindings({
        ingestKeyHeader: prefix,
        timestampHeader: ts,
        signatureHeader: sig,
        rawBody: body,
      }),
    ).rejects.toMatchObject({ code: "unauthorized", message: "ingest replay rejected" } satisfies Partial<AppError>);
  });
});
