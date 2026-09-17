import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { BlockchainEngine } from "@omnivigil/blockchain-engine";
import { TraditionalEngine } from "@omnivigil/traditional-engine";
import type { Asset } from "@omnivigil/core";
import { runWorkflow } from "./workflow.js";
import type { EngineJobResult } from "./types.js";

const here = dirname(fileURLToPath(import.meta.url));
const chainFx = join(here, "..", "..", "blockchain-engine", "fixtures", "contracts");
const tradFx = join(here, "..", "..", "traditional-engine", "fixtures");

function load(dir: string, name: string): string {
  return readFileSync(join(dir, name), "utf8");
}

const now = new Date();
const tenant = "11111111-1111-4111-8111-111111111111";
const project = "22222222-2222-4222-8222-222222222222";

function asset(partial: Partial<Asset> & Pick<Asset, "id" | "name" | "type" | "config">): Asset {
  return {
    tenantId: tenant,
    projectId: project,
    description: null,
    createdAt: now,
    updatedAt: now,
    createdBy: null,
    updatedBy: null,
    deletedAt: null,
    chainId: partial.type === "contract" ? 1 : null,
    address:
      partial.type === "contract" ? "0x0000000000000000000000000000000000000001" : null,
    ...partial,
  } as Asset;
}

describe("multi-domain attack vectors (live engines)", () => {
  it("flags reentrancy + access control, SSRF/IDOR/JWT, and a cross-domain path", async () => {
    const chain = new BlockchainEngine({ skipExternalTools: true });
    const trad = new TraditionalEngine({ skipExternalTools: true });
    const vault = asset({
      id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      name: "VulnerableBank",
      type: "contract",
      config: {
        chainId: 1,
        address: "0x0000000000000000000000000000000000000001",
        sources: {
          "ReentrancyVulnerable.sol": load(chainFx, "ReentrancyVulnerable.sol"),
          "MissingAccessControl.sol": load(chainFx, "MissingAccessControl.sol"),
        },
        criticality: 10,
      },
    });
    const portal = asset({
      id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
      name: "Portal",
      type: "web_app",
      config: {
        baseUrl: "https://app.example.com",
        environment: "production",
        sources: {
          "app.ts": load(tradFx, "app.ts"),
          "web3-bridge.ts": load(tradFx, "web3-bridge.ts"),
        },
        criticality: 9,
      },
    });
    const api = asset({
      id: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
      name: "Users API",
      type: "api",
      config: {
        baseUrl: "https://api.example.com",
        openApiDocument: load(tradFx, "openapi.json"),
        criticality: 8,
      },
    });

    const result = await runWorkflow({
      tenantName: "Acme",
      projectName: "Portal + Vault",
      engine: "orchestrated",
      trigger: "api",
      assets: [vault, portal, api],
      workerConcurrency: 3,
      async scanBlockchain(a): Promise<EngineJobResult> {
        const sources = (a.config as { sources: Record<string, string> }).sources;
        const scanned = await chain.scan({
          asset: { name: a.name, chainId: 1, address: "0x0000000000000000000000000000000000000001", vm: "evm" },
          sources: Object.entries(sources).map(([path, content]) => ({ path, content })),
        });
        return {
          engine: "blockchain",
          asset: a,
          findings: scanned.findings,
          attackPaths: scanned.attackPaths,
        };
      },
      async scanTraditional(a): Promise<EngineJobResult> {
        const cfg = a.config as {
          sources?: Record<string, string>;
          openApiDocument?: string;
          baseUrl?: string;
          environment?: "production" | "staging" | "development";
        };
        const scanned = await trad.scan({
          asset: {
            name: a.name,
            type: a.type === "api" ? "api" : "web_app",
            baseUrl: cfg.baseUrl,
            environment: cfg.environment,
          },
          sources: Object.entries(cfg.sources ?? {}).map(([path, content]) => ({ path, content })),
          openApi: cfg.openApiDocument,
          relatedContracts: [
            { name: "VulnerableBank", address: "0x0000000000000000000000000000000000000001", chainId: 1 },
          ],
          relatedBlockchainFindings: [
            { title: "Reentrancy in withdraw", severity: "critical", detectorId: "reentrancy-cei" },
          ],
        });
        return {
          engine: "traditional",
          asset: a,
          findings: scanned.findings,
          attackPaths: scanned.attackPaths,
        };
      },
    });

    const ids = new Set(result.findings.map((f) => f.detectorId));
    expect(ids.has("reentrancy-cei")).toBe(true);
    expect(ids.has("access-control-missing")).toBe(true);
    expect(ids.has("ssrf-url")).toBe(true);
    expect(ids.has("jwt-misconfiguration")).toBe(true);
    expect([...ids].some((id) => id.includes("idor") || id === "api-idor" || id === "api-bfla" || id === "api-missing-auth")).toBe(
      true,
    );
    expect(ids.has("cross-domain-web3-bridge") || result.attackPaths.some((p) => /cross-domain/i.test(p.title))).toBe(
      true,
    );
    expect(result.findings.every((f) => (f.complianceMappings?.length ?? 0) > 0)).toBe(true);
    expect(JSON.stringify(result.findings.map((f) => f.evidence))).not.toMatch(/exploit payload/i);
  });
});
