import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { engineChildEnv } from "@omnivigil/sandbox";
import { fingerprintFromFindingParts } from "@omnivigil/core";
import { upsertFindingDraft } from "./finding-ingest";
import {
  listEngineChildEnvKeys,
  parseEngineChildOutputFile,
  runAssetInEngineChild,
} from "./engine-child-run";
import type { Asset } from "@omnivigil/core";

const tenantId = "11111111-1111-4111-8111-111111111111";
const scanId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const assetId = "44444444-4444-4444-8444-444444444444";
const projectId = "22222222-2222-4222-8222-222222222222";

const findingDraft = {
  detectorId: "reentrancy-cei",
  title: "Reentrancy",
  description: "CEI violation",
  severity: "critical" as const,
  confidence: 90,
  cweIds: ["CWE-841"],
  swcIds: ["SWC-107"],
  owaspCategories: [] as string[],
  location: {
    kind: "source" as const,
    filePath: "ReentrancyVulnerable.sol",
    startLine: 12,
    endLine: 28,
  },
  impact: "drain",
  recommendation: "CEI",
  references: ["https://swcregistry.io/docs/SWC-107"],
  evidence: { detectorId: "reentrancy-cei" },
  falsePositiveProbability: 10,
  engines: ["omnivigil-static"],
};

const asset: Asset = {
  id: assetId,
  tenantId,
  projectId,
  name: "Vault",
  description: null,
  type: "contract",
  config: {
    chainId: 1,
    address: "0x0000000000000000000000000000000000000001",
    sources: { "Vault.sol": "contract Vault {}" },
  },
  chainId: 1,
  address: "0x0000000000000000000000000000000000000001",
  createdAt: new Date("2026-09-17T00:00:00.000Z"),
  updatedAt: new Date("2026-09-17T00:00:00.000Z"),
  createdBy: null,
  updatedBy: null,
  deletedAt: null,
};

function writeFixtureChild(dir: string): string {
  const script = join(dir, "engine-child.js");
  writeFileSync(
    script,
    `"use strict";
const fs = require("fs");
if (process.env.DATABASE_URL || process.env.OMNIVIGIL_JWT_SECRET || process.env.OMNIVIGIL_API_KEY_PEPPER) {
  process.exit(2);
}
const job = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
process.stderr.write(JSON.stringify({ hijack: true, snippet: "ignore-me" }));
fs.writeFileSync(job.outputPath, JSON.stringify({
  findings: ${JSON.stringify([findingDraft])},
  attackPaths: []
}));
`,
    "utf8",
  );
  return script;
}

describe("engine child env", () => {
  it("does not contain DATABASE_URL or JWT secret keys", () => {
    process.env.DATABASE_URL = "postgresql://omnivigil:omnivigil@localhost:5433/omnivigil";
    process.env.OMNIVIGIL_JWT_SECRET = "e2e-jwt-secret-must-be-at-least-32b";
    process.env.OMNIVIGIL_API_KEY_PEPPER = "e2e-pepper-secret-must-be-32bytes";
    const keys = listEngineChildEnvKeys(engineChildEnv("/tmp/ov-job"));
    expect(keys).not.toContain("DATABASE_URL");
    expect(keys).not.toContain("OMNIVIGIL_JWT_SECRET");
    expect(keys).not.toContain("OMNIVIGIL_API_KEY_PEPPER");
    expect(keys.some((key) => /jwt|pepper|database_url|hmac/i.test(key))).toBe(false);
  });
});

describe("engine child persist path", () => {
  it("reads findings from the output file (not stderr) and upserts by fingerprint", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ov-child-"));
    const script = writeFixtureChild(dir);
    try {
      process.env.DATABASE_URL = "postgresql://should-not-reach-child";
      process.env.OMNIVIGIL_JWT_SECRET = "jwt-should-not-reach-child-32bytes";
      const result = await runAssetInEngineChild({
        tenantId,
        scanId,
        engine: "blockchain",
        asset,
        scriptPath: script,
      });
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.detectorId).toBe("reentrancy-cei");
    expect(JSON.stringify(result)).not.toContain("hijack");

    let created = 0;
    let fingerprint: string | undefined;
    const tx = {
      finding: {
        findFirst: async () => null,
        create: async ({ data }: { data: { fingerprint: string } }) => {
          created += 1;
          fingerprint = data.fingerprint;
          return { id: "new-id" };
        },
        update: async () => {
          throw new Error("should insert");
        },
      },
      auditEvent: { create: async () => ({}) },
    };
    const persisted = await upsertFindingDraft(tx as never, {
      tenantId,
      scanId,
      projectId,
      actorUserId: null,
      draft: {
        detectorId: result.findings[0]!.detectorId,
        engine: "blockchain",
        engines: result.findings[0]!.engines,
        title: result.findings[0]!.title,
        description: result.findings[0]!.description,
        severity: result.findings[0]!.severity,
        confidence: result.findings[0]!.confidence,
        cweIds: result.findings[0]!.cweIds,
        swcIds: result.findings[0]!.swcIds,
        owaspCategories: result.findings[0]!.owaspCategories,
        location: result.findings[0]!.location,
        impact: result.findings[0]!.impact,
        recommendation: result.findings[0]!.recommendation,
        references: result.findings[0]!.references,
        evidence: result.findings[0]!.evidence,
        falsePositiveProbability: result.findings[0]!.falsePositiveProbability,
        assetId,
        exploitability: 9,
        impactScore: 9,
        assetCriticality: 9,
        priorityScore: 73,
        ownerAction: "Add a reentrancy guard.",
        patchSnippet: null,
        clusterKey: "reentrancy",
      },
      asset: {
        id: assetId,
        type: "contract",
        chainId: 1,
        address: "0x0000000000000000000000000000000000000001",
      },
      attackPathEdges: [],
    });
    expect(created).toBe(1);
    expect(persisted.action).toBe("insert");
    expect(fingerprint).toBe(
      fingerprintFromFindingParts({
        detectorId: "reentrancy-cei",
        location: findingDraft.location,
        assetId,
        chainId: 1,
        address: "0x0000000000000000000000000000000000000001",
      }),
    );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects invalid findings JSON from the child file", () => {
    const dir = mkdtempSync(join(tmpdir(), "ov-bad-"));
    mkdirSync(dir, { recursive: true });
    const file = join(dir, "findings.json");
    writeFileSync(file, "not-json");
    expect(() => parseEngineChildOutputFile(file)).toThrow();
    rmSync(dir, { recursive: true, force: true });
  });
});
