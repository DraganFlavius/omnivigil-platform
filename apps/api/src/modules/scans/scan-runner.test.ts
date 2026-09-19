import { describe, expect, it } from "vitest";
import { pickContractAssets, pickTraditionalAssets } from "./scan-runner.service";
import type { Asset } from "@omnivigil/core";

const now = new Date("2026-09-16T00:00:00.000Z");

function contract(id: string): Asset {
  return {
    id,
    tenantId: "22222222-2222-4222-8222-222222222222",
    projectId: "33333333-3333-4333-8333-333333333333",
    name: "Vault",
    description: null,
    type: "contract",
    config: { chainId: 1, address: "0x0000000000000000000000000000000000000001" },
    chainId: 1,
    address: "0x0000000000000000000000000000000000000001",
    ownershipStatus: "verified",
    ownershipMethod: "dns",
    ownershipVerifiedAt: now,
    createdAt: now,
    updatedAt: now,
    createdBy: null,
    updatedBy: null,
    deletedAt: null,
  };
}

function web(id: string): Asset {
  return {
    ...contract(id),
    type: "web_app",
    config: { baseUrl: "https://example.com", environment: "production" },
    chainId: null,
    address: null,
  };
}

function api(id: string): Asset {
  return {
    ...contract(id),
    type: "api",
    config: { baseUrl: "https://api.example.com" },
    chainId: null,
    address: null,
  };
}

describe("pickContractAssets", () => {
  it("selects only contract assets for the blockchain engine", () => {
    const a = contract("11111111-1111-4111-8111-111111111111");
    const b = web("11111111-1111-4111-8111-111111111112");
    expect(pickContractAssets("blockchain", [a, b], null).map((x) => x.id)).toEqual([a.id]);
    expect(pickContractAssets("traditional", [a], null)).toEqual([]);
  });

  it("scopes to a single asset id when provided", () => {
    const a = contract("11111111-1111-4111-8111-111111111111");
    const b = contract("11111111-1111-4111-8111-111111111113");
    expect(pickContractAssets("blockchain", [a, b], b.id)).toEqual([b]);
  });
});

describe("pickTraditionalAssets", () => {
  it("selects non-contract assets for the traditional engine", () => {
    const a = contract("11111111-1111-4111-8111-111111111111");
    const b = web("11111111-1111-4111-8111-111111111112");
    const c = api("11111111-1111-4111-8111-111111111114");
    expect(pickTraditionalAssets("traditional", [a, b, c], null).map((x) => x.id)).toEqual([
      b.id,
      c.id,
    ]);
    expect(pickTraditionalAssets("blockchain", [b], null)).toEqual([]);
  });

  it("includes both families for orchestrated scans", () => {
    const a = contract("11111111-1111-4111-8111-111111111111");
    const b = web("11111111-1111-4111-8111-111111111112");
    expect(pickContractAssets("orchestrated", [a, b], null)).toEqual([a]);
    expect(pickTraditionalAssets("orchestrated", [a, b], null)).toEqual([b]);
  });
});
