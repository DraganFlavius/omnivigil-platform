import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { AppError } from "@omnivigil/core";
import type { PrismaClient } from "@prisma/client";
import { AuditService } from "../modules/audit/audit.service";
import { FindingsController } from "../modules/findings/findings.controller";
import { FindingsService } from "../modules/findings/findings.service";
import { signIngestBody } from "../modules/ingest/ingest-hmac";
import { resetIngestKeyRateForTests } from "../modules/ingest/ingest-rate";
import { resetIngestReplayForTests } from "../modules/ingest/ingest-replay";
import { IngestService } from "../modules/ingest/ingest.service";
import { connectLivePrisma, looksLikePostgres } from "../prisma/live-pg";
import {
  ADVERSARY_PEPPER,
  bindTenantMethods,
  cleanupHostileTenants,
  connectOwnerOrThrow,
  inspectAppRole,
  principalFor,
  requireLiveDatabaseUrl,
  seedHostileTenants,
  type HostileWorld,
} from "./live-world";

interface LiveCtx {
  owner: PrismaClient;
  app: ReturnType<typeof bindTenantMethods>;
  appClient: PrismaClient;
  world: HostileWorld;
  canProveRls: boolean;
}

const ingestFinding = (scanId: string, extras: Record<string, unknown> = {}) => ({
  scanId,
  ...extras,
  findings: [
    {
      detectorId: "xss-innerhtml",
      detectorVersion: "1",
      fingerprint: "c".repeat(16),
      severity: "high",
      confidence: 80,
      engine: "traditional",
      location: { kind: "source", filePath: "src/app.ts", startLine: 4, endLine: 4 },
      title: "innerHTML assignment",
      description: "Untrusted HTML sink.",
      recommendation: "Use textContent.",
    },
  ],
});

describe("adversary tenancy (live Postgres)", () => {
  let live: LiveCtx | null = null;
  let skippedNoUrl = false;

  beforeAll(async () => {
    const url = requireLiveDatabaseUrl(() => {
      skippedNoUrl = true;
    });
    if (!url) return;
    const owner = await connectOwnerOrThrow(url);
    const role = await inspectAppRole(owner);
    const world = await seedHostileTenants(owner);
    let appClient: PrismaClient = owner;
    let setLocalAppRole = false;
    let canProveRls = false;
    if (looksLikePostgres(role.appUrl)) {
      const connected = await connectLivePrisma(role.appUrl);
      if (!connected) {
        await cleanupHostileTenants(owner, world);
        await owner.$disconnect();
        throw new Error("Postgres unreachable: could not connect OMNIVIGIL_APP_DATABASE_URL");
      }
      appClient = connected;
      canProveRls = true;
    } else if (role.hasAppRole && role.isSuper) {
      setLocalAppRole = true;
      canProveRls = true;
    } else if (role.hasAppRole && !role.bypassesRls) {
      canProveRls = true;
    }
    live = {
      owner,
      app: bindTenantMethods(appClient, setLocalAppRole),
      appClient,
      world,
      canProveRls,
    };
  });

  afterAll(async () => {
    if (!live) return;
    await cleanupHostileTenants(live.owner, live.world);
    if (live.appClient !== live.owner) {
      await live.appClient.$disconnect().catch(() => undefined);
    }
    await live.owner.$disconnect();
  });

  function needLive(skip: () => void): LiveCtx | undefined {
    if (skippedNoUrl) {
      skip();
      return undefined;
    }
    if (!live) throw new Error("live Postgres context missing");
    return live;
  }

  it("1. withTenant(A) findMany findings without tenantId filter returns zero rows of B", async ({ skip }) => {
    const c = needLive(skip);
    if (!c) return;
    if (!c.canProveRls) {
      // omnivigil_app missing — do not claim RLS PASS on superuser-only.
      skip();
      return;
    }
    const rows = await c.app.withTenant(c.world.tenantA, (tx) => tx.finding.findMany());
    expect(rows.some((row) => row.tenantId === c.world.tenantB)).toBe(false);
    expect(rows.some((row) => row.fingerprint === c.world.fpB)).toBe(false);
    expect(rows.some((row) => row.id === c.world.findingB)).toBe(false);
    expect(rows.some((row) => row.id === c.world.findingA)).toBe(true);
  });

  it("2. GET /v1/findings as user A cannot see B fingerprint", async ({ skip }) => {
    const c = needLive(skip);
    if (!c) return;
    const findings = new FindingsService(c.app);
    const controller = new FindingsController(findings);
    const page = await controller.list(principalFor(c.world.tenantA, c.world.userA), {});
    const fingerprints = page.items.map((item) => item.fingerprint);
    expect(fingerprints).not.toContain(c.world.fpB);
    expect(JSON.stringify(page)).not.toContain(c.world.fpB);
    expect(JSON.stringify(page)).not.toContain(c.world.tenantB);
    expect(fingerprints).toContain(c.world.fpA);
  });

  it("3. GET /v1/audit/export as A contains no B tenantId", async ({ skip }) => {
    const c = needLive(skip);
    if (!c) return;
    const exported = await new AuditService(c.app).export(principalFor(c.world.tenantA, c.world.userA), {
      from: c.world.seededAt.toISOString(),
    });
    const raw = JSON.stringify(exported);
    expect(exported.tenantId).toBe(c.world.tenantA);
    expect(raw).not.toContain(c.world.tenantB);
    expect(exported.items.every((item) => item.tenantId === c.world.tenantA)).toBe(true);
  });

  it("4. PATCH /v1/findings/:idB as user A returns 404 not 403", async ({ skip }) => {
    const c = needLive(skip);
    if (!c) return;
    const findings = new FindingsService(c.app);
    const controller = new FindingsController(findings);
    try {
      await controller.patchStatus(principalFor(c.world.tenantA, c.world.userA), c.world.findingB, {
        status: "false_positive",
        reason: "cross-tenant probe",
      });
      throw new Error("expected not_found");
    } catch (error) {
      expect(error).toBeInstanceOf(AppError);
      const err = error as AppError;
      expect(err.code).toBe("not_found");
      expect(err.httpStatus).toBe(404);
      expect(err.code).not.toBe("forbidden");
      expect(err.message).not.toContain(c.world.fpB);
      expect(err.message).not.toContain(c.world.tenantB);
    }
    const still = await c.owner.finding.findUnique({ where: { id: c.world.findingB } });
    expect(still?.status).toBe("open");
    expect(still?.tenantId).toBe(c.world.tenantB);
  });

  it("5. HMAC ingest key of A + scanId of B → 404/403 and no new row", async ({ skip }) => {
    const c = needLive(skip);
    if (!c) return;
    if (!c.world.ingestLive) {
      skip();
      return;
    }
    resetIngestReplayForTests();
    resetIngestKeyRateForTests();
    const beforeA = await c.owner.finding.count({ where: { tenantId: c.world.tenantA } });
    const beforeB = await c.owner.finding.count({ where: { tenantId: c.world.tenantB } });
    const service = new IngestService(c.app, { get: () => ADVERSARY_PEPPER } as never);
    const ts = String(Math.floor(Date.now() / 1000));
    const rawBody = JSON.stringify(ingestFinding(c.world.scanB));
    try {
      await service.ingestFindings({
        ingestKeyHeader: c.world.ingestPrefixA,
        timestampHeader: ts,
        signatureHeader: signIngestBody(c.world.ingestSecretA, ts, rawBody),
        rawBody,
      });
      throw new Error("expected ingest to reject foreign scanId");
    } catch (error) {
      expect(error).toBeInstanceOf(AppError);
      const err = error as AppError;
      expect(["not_found", "forbidden"]).toContain(err.code);
      expect([403, 404]).toContain(err.httpStatus);
    }
    const afterA = await c.owner.finding.count({ where: { tenantId: c.world.tenantA } });
    const afterB = await c.owner.finding.count({ where: { tenantId: c.world.tenantB } });
    expect(afterA).toBe(beforeA);
    expect(afterB).toBe(beforeB);
  });

  it("10. live ingest body tenantId=B with key of A persists only under A", async ({ skip }) => {
    const c = needLive(skip);
    if (!c) return;
    if (!c.world.ingestLive) {
      skip();
      return;
    }
    resetIngestReplayForTests();
    resetIngestKeyRateForTests();
    const service = new IngestService(c.app, { get: () => ADVERSARY_PEPPER } as never);
    const ts = String(Math.floor(Date.now() / 1000));
    const rawBody = JSON.stringify(ingestFinding(c.world.scanA, { tenantId: c.world.tenantB }));
    const result = await service.ingestFindings({
      ingestKeyHeader: c.world.ingestPrefixA,
      timestampHeader: ts,
      signatureHeader: signIngestBody(c.world.ingestSecretA, ts, rawBody),
      rawBody,
    });
    expect(result.accepted).toBe(1);
    const stored = await c.owner.finding.findFirst({
      where: { id: result.findings[0]?.id },
    });
    expect(stored?.tenantId).toBe(c.world.tenantA);
    expect(stored?.tenantId).not.toBe(c.world.tenantB);
    const leaked = await c.owner.finding.findFirst({
      where: { tenantId: c.world.tenantB, fingerprint: stored?.fingerprint },
    });
    expect(leaked).toBeNull();
  });
});
