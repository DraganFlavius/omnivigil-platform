import type {
  ContractVm,
  FindingEvidence,
  FindingLocation,
  Severity,
} from "@omnivigil/core";

export type EngineId =
  | "omnivigil-static"
  | "omnivigil-bytecode"
  | "omnivigil-onchain"
  | "omnivigil-symbolic"
  | "omnivigil-protocol"
  | "omnivigil-ai"
  | "slither"
  | "aderyn"
  | "mythril"
  | "halmos"
  | "heimdall";

export type LanguageId = "solidity" | "yul" | "rust" | "move" | "bytecode" | "unknown";

export type ProtocolKind =
  | "unknown"
  | "token"
  | "vault"
  | "amm"
  | "lending"
  | "proxy"
  | "bridge"
  | "staking";

export interface SourceFile {
  path: string;
  content: string;
}

export interface ScanAssetRef {
  name: string;
  chainId: number;
  address: string;
  vm: ContractVm;
  compiler?: string;
}

export interface BlockchainScanInput {
  asset: ScanAssetRef;
  sources?: SourceFile[];
  bytecode?: string;
  rpcUrl?: string;
  /** Pre-fetched on-chain snapshot (tests / offline). */
  onChain?: OnChainSnapshot;
  allowSourceFetch?: boolean;
}

export interface OnChainSnapshot {
  bytecode?: string;
  owner?: string | null;
  ownerIsContract?: boolean;
  paused?: boolean | null;
  totalSupply?: string | null;
  nativeBalanceWei?: string;
  hasMint?: boolean;
  hasBlacklist?: boolean;
  taxBps?: number | null;
  lpLocked?: boolean | null;
  lpLockExpiry?: number | null;
  topHolderPercent?: number | null;
  recentTxAnomalies?: string[];
  implementation?: string | null;
  proxyAdmin?: string | null;
}

export interface EngineFindingDraft {
  detectorId: string;
  title: string;
  description: string;
  severity: Severity;
  confidence: number;
  cweIds: string[];
  swcIds: string[];
  owaspCategories: string[];
  location: FindingLocation;
  impact: string;
  recommendation: string;
  references: string[];
  evidence: FindingEvidence;
  falsePositiveProbability: number;
  engines: EngineId[];
}

export interface EngineAttackPath {
  title: string;
  description: string;
  severity: Severity;
  detectorIds: string[];
  nodes: { id: string; label: string }[];
  edges: { from: string; to: string; label?: string }[];
}

export interface StageReport {
  status: "completed" | "skipped" | "failed";
  durationMs: number;
  detail?: string;
}

export interface EngineScanResult {
  engine: "blockchain";
  findings: EngineFindingDraft[];
  attackPaths: EngineAttackPath[];
  protocol: ProtocolKind;
  language: LanguageId;
  generatedProperties: GeneratedProperty[];
  metadata: {
    stages: Record<string, StageReport>;
    toolsAvailable: Record<string, boolean>;
    chainName: string;
    vm: ContractVm;
    ethicalConstraints: {
      reportToOwnerOnly: true;
      generateExploits: false;
      executeExploits: false;
    };
  };
}

export interface GeneratedProperty {
  framework: "foundry" | "echidna";
  protocol: ProtocolKind;
  name: string;
  /** Owner-run invariant / property test. Never an exploit payload. */
  source: string;
}

export interface ToolRunResult {
  available: boolean;
  findings: EngineFindingDraft[];
  rawSummary?: string;
  detail?: string;
}

export interface ExternalToolAdapter {
  name: EngineId;
  run(input: BlockchainScanInput): Promise<ToolRunResult>;
}

export interface DecompilerAdapter {
  decompile(bytecode: string): Promise<{
    available: boolean;
    pseudoSource: string;
    functions: { selector: string; name?: string; ops: string[] }[];
    detail?: string;
  }>;
}

export interface RpcCall {
  to: string;
  data: string;
}

export interface RpcClient {
  getCode(address: string): Promise<string>;
  getBalance(address: string): Promise<bigint>;
  call(req: RpcCall): Promise<string>;
  getStorageAt(address: string, slot: string): Promise<string>;
  blockNumber(): Promise<number>;
}

export type DetectorFn = (ctx: AnalysisContext) => EngineFindingDraft[];

export interface DetectorModule {
  id: string;
  run: DetectorFn;
}

export interface AnalysisContext {
  input: BlockchainScanInput;
  files: SourceFile[];
  language: LanguageId;
  protocol: ProtocolKind;
  contracts: import("./solidity/ir.js").ParsedContract[];
  bytecode?: import("./bytecode/disasm.js").Disassembly;
  decompiled?: string;
  onChain?: OnChainSnapshot;
  callGraph: import("./protocol/call-graph.js").CallGraph;
}
