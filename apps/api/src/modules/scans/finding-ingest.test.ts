import { describe, expect, it } from "vitest";
import { decideFindingPersist, producingEngine, upsertFindingDraft } from "./finding-ingest";
import { fingerprintFromFindingParts } from "@omnivigil/core";

describe("decideFindingPersist", () => {
  it("inserts when nothing exists and when the only row is a false positive", () => {
    expect(decideFindingPersist(null)).toBe("insert");
    expect(decideFindingPersist({ status: "false_positive" })).toBe("insert");
  });

  it("updates an open finding in place", () => {
    expect(decideFindingPersist({ status: "open" })).toBe("update");
    expect(decideFindingPersist({ status: "confirmed" })).toBe("update");
  });

  it("reopens a remediated finding as a regression", () => {
    expect(decideFindingPersist({ status: "remediated" })).toBe("regress");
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
});

describe("producingEngine", () => {
  it("maps AI and traditional tags", () => {
    expect(producingEngine({ engine: "traditional", engines: ["omnivigil-static"] })).toBe("traditional");
    expect(producingEngine({ engine: "blockchain", engines: ["omnivigil-ai"] })).toBe("ai");
    expect(producingEngine({ engine: "blockchain", engines: ["omnivigil-static"] })).toBe("blockchain");
  });
});
