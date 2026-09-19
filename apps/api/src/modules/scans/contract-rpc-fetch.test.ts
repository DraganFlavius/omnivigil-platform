import { describe, expect, it, vi } from "vitest";
import { fetchVerifiedContractBytecode } from "./contract-rpc-fetch";

const address = "0x0000000000000000000000000000000000000001";

describe("fetchVerifiedContractBytecode", () => {
  it("missing chainId in allowlist → no fetch", async () => {
    const fetchImpl = vi.fn();
    const result = await fetchVerifiedContractBytecode({
      ownershipStatus: "verified",
      config: { chainId: 8453, address },
      allowlistRaw: "1=https://rpc.example/eth",
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });
    expect(result.skippedFetch).toBe(true);
    expect(result.bytecodeHash).toBeUndefined();
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("unverified ownership → no fetch even when allowlisted", async () => {
    const fetchImpl = vi.fn();
    const result = await fetchVerifiedContractBytecode({
      ownershipStatus: "unverified",
      config: { chainId: 1, address },
      allowlistRaw: "1=https://rpc.example/eth",
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });
    expect(result.skippedFetch).toBe(true);
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("verified + allowlist → eth_getCode bytecode for engine entry", async () => {
    const bytecode = "0x608060405234801561001057600080fd5b50";
    const fetchImpl = vi.fn(async (_url: string, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body)) as { method: string };
      expect(body.method).toBe("eth_getCode");
      return { json: async () => ({ result: bytecode }) };
    });
    const result = await fetchVerifiedContractBytecode({
      ownershipStatus: "verified",
      config: { chainId: 1, address },
      allowlistRaw: "1=https://rpc.example/eth",
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });
    expect(result.skippedFetch).toBe(false);
    expect(result.bytecode).toBe(bytecode);
    expect(result.bytecodeHash).toMatch(/^[a-f0-9]{64}$/);
    expect(fetchImpl).toHaveBeenCalledTimes(1);

    const { BlockchainEngine } = await import("@omnivigil/blockchain-engine");
    const scan = await new BlockchainEngine({ skipExternalTools: true }).scan({
      asset: { name: "Vault", chainId: 1, address, vm: "evm" },
      bytecode: result.bytecode,
    });
    expect(scan.findings).toBeDefined();
    expect(Array.isArray(scan.findings)).toBe(true);
  });
});
