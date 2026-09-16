import type { ContractVm } from "@omnivigil/core";

export interface ChainInfo {
  name: string;
  chainId: number;
  vm: ContractVm;
  kind: "evm" | "solana" | "move";
}

export const CHAINS: readonly ChainInfo[] = [
  { name: "Ethereum", chainId: 1, vm: "evm", kind: "evm" },
  { name: "Base", chainId: 8453, vm: "evm", kind: "evm" },
  { name: "Arbitrum One", chainId: 42161, vm: "evm", kind: "evm" },
  { name: "Optimism", chainId: 10, vm: "evm", kind: "evm" },
  { name: "Polygon", chainId: 137, vm: "evm", kind: "evm" },
  { name: "BNB Smart Chain", chainId: 56, vm: "evm", kind: "evm" },
  { name: "Avalanche C-Chain", chainId: 43114, vm: "evm", kind: "evm" },
  { name: "Solana", chainId: 101, vm: "solana", kind: "solana" },
  { name: "Sui", chainId: 784, vm: "sui", kind: "move" },
  { name: "Aptos", chainId: 637, vm: "aptos", kind: "move" },
] as const;

export function chainById(chainId: number): ChainInfo {
  return (
    CHAINS.find((c) => c.chainId === chainId) ?? {
      name: `chain-${chainId}`,
      chainId,
      vm: "evm",
      kind: "evm",
    }
  );
}

export function isSupportedEvm(chainId: number): boolean {
  const info = CHAINS.find((c) => c.chainId === chainId);
  return info?.kind === "evm" || !info;
}
