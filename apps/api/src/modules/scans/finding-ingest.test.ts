import { describe, expect, it } from "vitest";
import { decideFindingPersist, producingEngine, upsertFindingDraft } from "./finding-ingest";
import { fingerprintFromFindingParts } from "@omnivigil/core";

describe("decideFindingPersist", () => {
  it("inserts when nothing exists", () => {
    expect(decideFindingPersist(null)).toBe("insert");
  });

  it("does not insert a second row for a false positive; records regression instead", () => {
    expect(decideFindingPersist({ status: "false_positive" })).toBe("fp_regress");
  });

  it("updates an open finding in place", () => {
    expect(decideFindingPersist({ status: "open" })).toBe("update");
    expect(decideFindingPersist({ status: "confirmed" })).toBe("update");
  });

  it("reopens a remediated finding as a regression", () => {
    expect(decideFindingPersist({ status: "remediated" })).toBe("regress");
  });

  it("does not auto-reopen accepted_risk or suppressed", () => {
    expect(decideFindingPersist({ status: "accepted_risk" })).toBe("update");
    expect(decideFindingPersist({ status: "suppressed" })).toBe("update");
  });
});

describe("finding dedup identity", () => {
  it("two scans of the same ReentrancyVulnerable hit share one fingerprint", () => {
    const loc = { kind: "source" as const, filePath: "ReentrancyVulnerable.sol", startLine: 12, endLine: 28 };
    const first = fingerprintFromFindingParts({
      detectorId: "reentrancy-cei",
      location: loc,
      assetId: "44444444-4444-4444-8444-444444444444",
      chainId: 1,
      address: "0x0000000000000000000000000000000000000001",
    });
    const second = fingerprintFromFindingParts({
      detectorId: "reentrancy-cei",
      location: loc,
      assetId: "44444444-4444-4444-8444-444444444444",
      chainId: 1,
      address: "0x0000000000000000000000000000000000000001",
    });
    expect(first).toBe(second);
    expect(decideFindingPersist({ status: "open" })).toBe("update");
  });

  it("updates lastSeenScanId on a second scan instead of inserting another open row", async () => {
    const firstScan = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const secondScan = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    const existing = {
      id: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
      status: "open" as const,
      enginesAgreeing: ["blockchain"],
      consensusCount: 1,
    };
    let created = 0;
    let lastSeen: string | undefined;
    const tx = {
      finding: {
        findFirst: async () => existing,
        create: async () => {
          created += 1;
          return { id: "new-id" };
        },
        update: async ({ data }: { data: { lastSeenScanId: string } }) => {
          lastSeen = data.lastSeenScanId;
          existing.consensusCount += 1;
          return { id: existing.id };
        },
      },
      auditEvent: { create: async () => ({}) },
    };
    const draft = {
      detectorId: "reentrancy-cei",
      engine: "blockchain",
      engines: ["omnivigil-static"],
      title: "Reentrancy",
      description: "CEI violation",
      severity: "critical" as const,
      confidence: 90,
      cweIds: ["CWE-841"],
      swcIds: ["SWC-107"],
      owaspCategories: [],
      location: {
        kind: "source" as const,
        filePath: "ReentrancyVulnerable.sol",
        startLine: 12,
        endLine: 28,
      },
      impact: "drain",
      recommendation: "CEI",
      references: ["https://swcregistry.io/docs/SWC-107"],
      evidence: {},
      falsePositiveProbability: 10,
      assetId: "44444444-4444-4444-8444-444444444444",
      exploitability: 9,
      impactScore: 9,
      assetCriticality: 9,
      priorityScore: 73,
      ownerAction: "Add a reentrancy guard.",
      patchSnippet: null,
      clusterKey: "reentrancy",
    };
    const result = await upsertFindingDraft(tx as never, {
      tenantId: "11111111-1111-4111-8111-111111111111",
      scanId: secondScan,
      projectId: "22222222-2222-4222-8222-222222222222",
      actorUserId: null,
      draft,
      asset: {
        id: draft.assetId,
        type: "contract",
        chainId: 1,
        address: "0x0000000000000000000000000000000000000001",
      },
      attackPathEdges: [],
    });
    expect(created).toBe(0);
    expect(result.action).toBe("update");
    expect(result.id).toBe(existing.id);
    expect(lastSeen).toBe(secondScan);
    expect(lastSeen).not.toBe(firstScan);
  });

  it("keeps false_positive status, sets evidence.regressedAt, and audits", async () => {
    const existing = {
      id: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
      status: "false_positive" as const,
      enginesAgreeing: ["blockchain"],
      consensusCount: 1,
      evidence: { detectorId: "reentrancy-cei" },
    };
    let created = 0;
    let updatedStatus: string | undefined;
    let evidence: Record<string, unknown> | undefined;
    let auditAction: string | undefined;
    const tx = {
      finding: {
        findFirst: async () => existing,
        create: async () => {
          created += 1;
          return { id: "new-id" };
        },
        update: async ({ data }: { data: { status: string; evidence: Record<string, unknown> } }) => {
          updatedStatus = data.status;
          evidence = data.evidence;
          return { id: existing.id };
        },
      },
      auditEvent: {
        create: async ({ data }: { data: { action: string } }) => {
          auditAction = data.action;
          return {};
        },
      },
    };
    const draft = {
      detectorId: "reentrancy-cei",
      engine: "blockchain",
      engines: ["omnivigil-static"],
      title: "Reentrancy",
      description: "CEI violation",
      severity: "critical" as const,
      confidence: 90,
      cweIds: ["CWE-841"],
      swcIds: ["SWC-107"],
      owaspCategories: [],
      location: {
        kind: "source" as const,
        filePath: "ReentrancyVulnerable.sol",
        startLine: 12,
        endLine: 28,
      },
      impact: "drain",
      recommendation: "CEI",
      references: ["https://swcregistry.io/docs/SWC-107"],
      evidence: {},
      falsePositiveProbability: 10,
      assetId: "44444444-4444-4444-8444-444444444444",
      exploitability: 9,
      impactScore: 9,
      assetCriticality: 9,
      priorityScore: 73,
      ownerAction: "Add a reentrancy guard.",
      patchSnippet: null,
      clusterKey: "reentrancy",
    };
    const result = await upsertFindingDraft(tx as never, {
      tenantId: "11111111-1111-4111-8111-111111111111",
      scanId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
      projectId: "22222222-2222-4222-8222-222222222222",
      actorUserId: null,
      draft,
      asset: {
        id: draft.assetId,
        type: "contract",
        chainId: 1,
        address: "0x0000000000000000000000000000000000000001",
      },
      attackPathEdges: [],
    });
    expect(created).toBe(0);
    expect(result.action).toBe("fp_regress");
    expect(updatedStatus).toBe("false_positive");
    expect(typeof evidence?.regressedAt).toBe("string");
    expect(auditAction).toBe("finding.regressed");
  });
});

describe("producingEngine", () => {
  it("maps AI and traditional tags", () => {
    expect(producingEngine({ engine: "traditional", engines: ["omnivigil-static"] })).toBe("traditional");
    expect(producingEngine({ engine: "blockchain", engines: ["omnivigil-ai"] })).toBe("ai");
    expect(producingEngine({ engine: "blockchain", engines: ["omnivigil-static"] })).toBe("blockchain");
  });
});

describe("finding dedup (live upsert)", () => {
  it("two persist calls with the same fingerprint update one row", async ({ skip }) => {
    const { connectLivePrisma, liveDatabaseUrl, newLiveIds } = await import("../../prisma/live-pg");
    const ownerUrl = liveDatabaseUrl();
    if (!/^postgres(ql)?:\/\//.test(ownerUrl)) {
      if (process.env.CI === "true" || process.env.CI === "1") {
        throw new Error("Postgres unreachable: DATABASE_URL is missing");
      }
      skip();
      return;
    }
    const prisma = await connectLivePrisma(ownerUrl);
    if (!prisma) {
      throw new Error("Postgres unreachable: could not connect DATABASE_URL");
    }
    const ids = newLiveIds();
    const marker = `dedup-itest-${ids.tenantId.slice(0, 8)}`;
    const loc = {
      kind: "source" as const,
      filePath: "ReentrancyVulnerable.sol",
      startLine: 12,
      endLine: 28,
    };
    const draft = {
      detectorId: "reentrancy-cei",
      engine: "blockchain",
      engines: ["omnivigil-static"],
      title: "Reentrancy",
      description: "CEI violation",
      severity: "critical" as const,
      confidence: 90,
      cweIds: ["CWE-841"],
      swcIds: ["SWC-107"],
      owaspCategories: [] as string[],
      location: loc,
      impact: "drain",
      recommendation: "CEI",
      references: ["https://swcregistry.io/docs/SWC-107"],
      evidence: {},
      falsePositiveProbability: 10,
      assetId: ids.assetId,
      exploitability: 9,
      impactScore: 9,
      assetCriticality: 9,
      priorityScore: 73,
      ownerAction: "Add a reentrancy guard.",
      patchSnippet: null,
      clusterKey: "reentrancy",
    };
    const fingerprint = fingerprintFromFindingParts({
      detectorId: draft.detectorId,
      location: loc,
      assetId: ids.assetId,
      chainId: 1,
      address: "0x0000000000000000000000000000000000000001",
    });
    try {
      await prisma.tenant.create({
        data: { id: ids.tenantId, name: marker, slug: marker.slice(0, 63), status: "active" },
      });
      await prisma.project.create({
        data: { id: ids.projectId, tenantId: ids.tenantId, name: marker, status: "active" },
      });
      await prisma.asset.create({
        data: {
          id: ids.assetId,
          tenantId: ids.tenantId,
          projectId: ids.projectId,
          name: marker,
          type: "contract",
          config: { chainId: 1, address: "0x0000000000000000000000000000000000000001" },
          chainId: 1,
          address: "0x0000000000000000000000000000000000000001",
        },
      });
      await prisma.scan.create({
        data: {
          id: ids.scanA,
          tenantId: ids.tenantId,
          projectId: ids.projectId,
          assetId: ids.assetId,
          engine: "blockchain",
          status: "queued",
        },
      });
      await prisma.scan.create({
        data: {
          id: ids.scanB,
          tenantId: ids.tenantId,
          projectId: ids.projectId,
          assetId: ids.assetId,
          engine: "blockchain",
          status: "queued",
        },
      });
      await prisma.$transaction(async (tx) => {
        await tx.$executeRaw`SELECT set_config('app.current_tenant_id', ${ids.tenantId}, true)`;
        const first = await upsertFindingDraft(tx, {
          tenantId: ids.tenantId,
          scanId: ids.scanA,
          projectId: ids.projectId,
          actorUserId: null,
          draft,
          asset: {
            id: ids.assetId,
            type: "contract",
            chainId: 1,
            address: "0x0000000000000000000000000000000000000001",
          },
          attackPathEdges: [],
        });
        const second = await upsertFindingDraft(tx, {
          tenantId: ids.tenantId,
          scanId: ids.scanB,
          projectId: ids.projectId,
          actorUserId: null,
          draft,
          asset: {
            id: ids.assetId,
            type: "contract",
            chainId: 1,
            address: "0x0000000000000000000000000000000000000001",
          },
          attackPathEdges: [],
        });
        expect(first.id).toBe(second.id);
        expect(second.action).toBe("update");
      });
      const rows = await prisma.finding.findMany({
        where: { tenantId: ids.tenantId, fingerprint },
      });
      expect(rows).toHaveLength(1);
      expect(rows[0]!.lastSeenScanId).toBe(ids.scanB);
      expect(rows[0]!.lastSeenScanId).not.toBe(ids.scanA);
    } finally {
      await prisma.auditEvent.deleteMany({ where: { tenantId: ids.tenantId } });
      await prisma.finding.deleteMany({ where: { tenantId: ids.tenantId } });
      await prisma.scan.deleteMany({ where: { tenantId: ids.tenantId } });
      await prisma.asset.deleteMany({ where: { tenantId: ids.tenantId } });
      await prisma.project.deleteMany({ where: { tenantId: ids.tenantId } });
      await prisma.tenant.deleteMany({ where: { id: ids.tenantId } });
      await prisma.$disconnect();
    }
  });
});
