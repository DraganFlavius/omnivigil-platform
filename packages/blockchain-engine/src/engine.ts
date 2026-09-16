import type { ContractAssetConfig } from "@omnivigil/core";
import { runPipeline, type EnginePorts } from "./pipeline.js";
import type { BlockchainScanInput, EngineScanResult, SourceFile } from "./types.js";

export const ENGINE_ID = "blockchain" as const;
export const ENGINE_IMPLEMENTED = true;

export class BlockchainEngine {
  constructor(private readonly ports: EnginePorts = {}) {}

  async scan(input: BlockchainScanInput): Promise<EngineScanResult> {
    const vm = input.asset.vm ?? "evm";
    return runPipeline({ ...input, asset: { ...input.asset, vm } }, this.ports);
  }
}

export function sourcesFromConfig(config: ContractAssetConfig): SourceFile[] {
  if (!config.sources) return [];
  const files: SourceFile[] = [];
  for (const [path, raw] of Object.entries(config.sources)) {
    if (typeof raw !== "string") continue;
    files.push({ path, content: raw });
  }
  return files;
}

export function inputFromContractConfig(
  name: string,
  config: ContractAssetConfig,
  extras?: Partial<BlockchainScanInput>,
): BlockchainScanInput {
  return {
    asset: {
      name,
      chainId: config.chainId,
      address: config.address,
      vm: config.vm ?? "evm",
      compiler: config.compiler,
    },
    sources: sourcesFromConfig(config),
    bytecode: config.bytecode,
    rpcUrl: config.rpcUrl,
    ...extras,
  };
}

export async function scanSoliditySource(
  source: string,
  path = "Contract.sol",
  ports?: EnginePorts,
): Promise<EngineScanResult> {
  return new BlockchainEngine({ skipExternalTools: true, ...ports }).scan({
    asset: {
      name: "fixture",
      chainId: 1,
      address: "0x0000000000000000000000000000000000000001",
      vm: "evm",
    },
    sources: [{ path, content: source }],
  });
}
