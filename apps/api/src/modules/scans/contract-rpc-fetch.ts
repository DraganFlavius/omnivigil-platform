import {
  rpcUrlForChain,
  type ContractAssetConfig,
} from "@omnivigil/core";
import { ethGetCode, type EthGetCodeResult } from "@omnivigil/orchestrator";

export interface ContractScanMaterials {
  /** Injected into child config; never pass raw rpcUrl to the child. */
  bytecode?: string;
  bytecodeHash?: string;
  /** True when allowlist lacked this chainId (caller must not fetch). */
  skippedFetch: boolean;
}

/**
 * Verified contracts may eth_getCode via the operator allowlist.
 * Tenant never supplies rpcUrl. Missing chainId → no fetch.
 */
export async function fetchVerifiedContractBytecode(opts: {
  ownershipStatus: string;
  config: ContractAssetConfig;
  allowlistRaw?: string;
  fetchImpl?: typeof fetch;
}): Promise<ContractScanMaterials> {
  const allowlisted = rpcUrlForChain(opts.config.chainId, opts.allowlistRaw);
  if (!allowlisted) {
    return { skippedFetch: true, bytecode: opts.config.bytecode };
  }
  if (opts.ownershipStatus !== "verified") {
    return { skippedFetch: true, bytecode: opts.config.bytecode };
  }
  let fetched: EthGetCodeResult | null = null;
  try {
    fetched = await ethGetCode({
      rpcUrl: allowlisted,
      address: opts.config.address,
      fetchImpl: opts.fetchImpl,
    });
  } catch {
    fetched = null;
  }
  if (!fetched) {
    return { skippedFetch: false, bytecode: opts.config.bytecode };
  }
  return {
    skippedFetch: false,
    bytecode: fetched.bytecode,
    bytecodeHash: fetched.bytecodeHash,
  };
}
