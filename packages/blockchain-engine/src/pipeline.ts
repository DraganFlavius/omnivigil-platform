import type { ContractVm } from "@omnivigil/core";
import type {
  AnalysisContext,
  BlockchainScanInput,
  EngineScanResult,
  ExternalToolAdapter,
  LanguageId,
  OnChainSnapshot,
  ProtocolKind,
  RpcClient,
  SourceFile,
  StageReport,
} from "./types.js";
import { mergeFindings } from "./confidence.js";
import { sanitizeResultFindings } from "./ethics.js";
import { ethicalConstraints } from "./ethics.js";
import { parseSolidityProject, parseStageDetail } from "./solidity/parse-project.js";
import type { AnalysisCache } from "@omnivigil/platform";
import { runCustomDetectors } from "./static/index.js";
import { analyzeBytecode, disassemble } from "./bytecode/analyzer.js";
import { builtinDecompiler } from "./bytecode/decompiler.js";
import { analyzeOnChain } from "./onchain/analyze.js";
import { createHttpRpc, probeOnChain } from "./onchain/rpc.js";
import { chainById } from "./chains/registry.js";
import { detectMove, detectSolana } from "./chains/non-evm.js";
import { buildCallGraph } from "./protocol/call-graph.js";
import { classifyProtocol, detectForks } from "./protocol/forks.js";
import { buildAttackPaths } from "./protocol/attack-paths.js";
import { generateProperties } from "./fuzzing/properties.js";
import { checkInvariants } from "./symbolic/invariants.js";
import { aderynAdapter, halmosAdapter, mythrilAdapter, slitherAdapter } from "./adapters/external.js";
import { runAiAgents } from "./ai/agents.js";

export interface EnginePorts {
  slither?: ExternalToolAdapter;
  aderyn?: ExternalToolAdapter;
  mythril?: ExternalToolAdapter;
  halmos?: ExternalToolAdapter;
  rpcFactory?: (url: string) => RpcClient;
  now?: () => number;
  /** Skip spawning Slither/Aderyn/Mythril/Halmos (tests and air-gapped scans). */
  skipExternalTools?: boolean;
  /** Content-addressed AST / RPC cache. */
  cache?: AnalysisCache;
}

function timed(): { start: number; done: (status: StageReport["status"], detail?: string) => StageReport } {
  const start = Date.now();
  return {
    start,
    done: (status, detail) => ({ status, durationMs: Date.now() - start, detail }),
  };
}

export function detectLanguage(files: SourceFile[], vm: ContractVm): LanguageId {
  if (vm === "solana") return "rust";
  if (vm === "sui" || vm === "aptos") return "move";
  const blob = files.map((f) => f.content + f.path).join("\n");
  if (/pragma\s+solidity|contract\s+\w+/.test(blob)) return "solidity";
  if (/use\s+anchor_lang|#\[program\]/.test(blob)) return "rust";
  if (/\bmodule\s+\w+::/.test(blob) || /\bpublic\s+entry\s+fun\b/.test(blob)) return "move";
  if (files.length > 0 && files.every((f) => f.path.endsWith(".rs"))) return "rust";
  if (files.length > 0 && files.every((f) => f.path.endsWith(".move"))) return "move";
  return files.length ? "unknown" : "bytecode";
}

function detectProtocol(files: SourceFile[], language: LanguageId): ProtocolKind {
  if (language !== "solidity" && language !== "unknown") return "unknown";
  return classifyProtocol(files.map((f) => f.content).join("\n"));
}

export async function runPipeline(
  input: BlockchainScanInput,
  ports: EnginePorts = {},
): Promise<EngineScanResult> {
  const stages: Record<string, StageReport> = {};
  const toolsAvailable: Record<string, boolean> = {};
  const files = [...(input.sources ?? [])];
  const language = detectLanguage(files, input.asset.vm);
  const protocol = detectProtocol(files, language);
  const chain = chainById(input.asset.chainId);

  let onChain = input.onChain;
  const rpcUrl = input.rpcUrl;
  if (!onChain && rpcUrl && input.asset.vm === "evm") {
    const t = timed();
    try {
      const factory = ports.rpcFactory ?? createHttpRpc;
      const inner = factory(rpcUrl);
      const rpc = ports.cache
        ? {
            getCode: (address: string) =>
              ports.cache!.wrapAsync("rpc", [rpcUrl, "eth_getCode", address], () => inner.getCode(address)),
            getBalance: (address: string) =>
              ports.cache!.wrapAsync("rpc", [rpcUrl, "eth_getBalance", address], () => inner.getBalance(address)),
            call: (req: { to: string; data: string }) =>
              ports.cache!.wrapAsync("rpc", [rpcUrl, "eth_call", req.to, req.data], () => inner.call(req)),
            getStorageAt: (address: string, slot: string) =>
              ports.cache!.wrapAsync("rpc", [rpcUrl, "eth_getStorageAt", address, slot], () =>
                inner.getStorageAt(address, slot),
              ),
            blockNumber: () =>
              ports.cache!.wrapAsync("rpc", [rpcUrl, "eth_blockNumber"], () => inner.blockNumber()),
          }
        : inner;
      onChain = await probeOnChain(rpc, input.asset.address);
      stages.onchainFetch = t.done("completed");
    } catch (error) {
      stages.onchainFetch = t.done("failed", error instanceof Error ? error.message : String(error));
    }
  } else {
    stages.onchainFetch = { status: onChain ? "completed" : "skipped", durationMs: 0, detail: "snapshot-or-none" };
  }

  const bytecodeHex = input.bytecode ?? onChain?.bytecode;
  const bytecode = bytecodeHex && bytecodeHex !== "0x" ? disassemble(bytecodeHex) : undefined;

  const tParse = timed();
  const skipSolc = Boolean(ports.skipExternalTools) || process.env.OMNIVIGIL_SKIP_EXTERNAL_TOOLS === "true";
  const parse = async () =>
    language === "solidity" || language === "unknown"
      ? parseSolidityProject(files, { skipSolc })
      : { contracts: [], parser: "regex-fallback" as const, solcVersion: "missing", compileErrors: [], astCompileOk: false };
  const parsed = ports.cache
    ? await ports.cache.wrapAsync("ast", files.map((f) => `${f.path}\n${f.content}`), parse)
    : await parse();
  const contracts = parsed.contracts;
  stages.parse = tParse.done("completed", parseStageDetail(parsed));

  if (!bytecode && files.length === 0 && !onChain) {
    throw new Error("scan requires sources, bytecode, or on-chain data");
  }

  const tGraph = timed();
  const callGraph = buildCallGraph(contracts);
  stages.callGraph = tGraph.done("completed", `${callGraph.nodes.length} nodes`);

  let decompiled: string | undefined;
  if ((!files.length || language === "bytecode") && bytecodeHex) {
    const tDec = timed();
    const dec = await builtinDecompiler.decompile(bytecodeHex);
    decompiled = dec.pseudoSource;
    stages.decompile = tDec.done("completed", dec.detail);
  } else {
    stages.decompile = { status: "skipped", durationMs: 0 };
  }

  const ctx: AnalysisContext = {
    input,
    files,
    language,
    protocol,
    contracts,
    bytecode,
    decompiled,
    onChain,
    callGraph,
  };

  const tStatic = timed();
  const custom = language === "solidity" || language === "unknown" ? runCustomDetectors(ctx) : [];
  stages.customDetectors = tStatic.done("completed", `${custom.length} findings`);

  const runAdapter = async (key: string, adapter: ExternalToolAdapter | undefined) => {
    const t = timed();
    if (!adapter || ports.skipExternalTools) {
      stages[key] = t.done("skipped", ports.skipExternalTools ? "skipExternalTools" : "disabled");
      toolsAvailable[key] = false;
      return [];
    }
    try {
      const result = await adapter.run(input);
      toolsAvailable[key] = result.available;
      stages[key] = t.done(result.available ? "completed" : "skipped", result.detail ?? result.rawSummary);
      return result.findings;
    } catch (error) {
      toolsAvailable[key] = false;
      stages[key] = t.done("failed", error instanceof Error ? error.message : String(error));
      return [];
    }
  };

  const slitherF = await runAdapter("slither", ports.slither ?? slitherAdapter);
  const aderynF = await runAdapter("aderyn", ports.aderyn ?? aderynAdapter);
  const mythrilF = await runAdapter("mythril", ports.mythril ?? mythrilAdapter);
  await runAdapter("halmos", ports.halmos ?? halmosAdapter);

  const tByte = timed();
  const byteF = analyzeBytecode(ctx);
  stages.bytecode = tByte.done(byteF.length ? "completed" : "skipped");

  const tOn = timed();
  const onF = analyzeOnChain(ctx);
  stages.onchainAnalyze = tOn.done(onChain ? "completed" : "skipped");

  const tSym = timed();
  const symF = checkInvariants(ctx);
  stages.symbolicLite = tSym.done("completed", `${symF.length} invariant notes`);

  const tFork = timed();
  const forkF = detectForks(ctx);
  stages.forks = tFork.done("completed");

  const tAlt = timed();
  const solF = detectSolana(ctx);
  const moveF = detectMove(ctx);
  stages.nonEvm = tAlt.done("completed", `solana=${solF.length} move=${moveF.length}`);

  const merged = mergeFindings([custom, slitherF, aderynF, mythrilF, byteF, onF, symF, forkF, solF, moveF]);

  const tAi = timed();
  const ai = runAiAgents(merged, {
    protocol,
    contractNames: contracts.map((c) => c.name),
    sourcePreview: files.map((f) => f.content).join("\n").slice(0, 20_000),
  });
  stages.ai = tAi.done("completed", ai.notes.slice(0, 4).join(" | "));

  const afterAi = mergeFindings([ai.findings]);
  const findings = sanitizeResultFindings(afterAi);
  const graphPaths = buildAttackPaths(findings, callGraph);
  const attackPaths = [...ai.attackPaths, ...graphPaths].slice(0, 12);
  const generatedProperties = generateProperties(protocol, contracts[0]?.name);

  return {
    engine: "blockchain",
    findings,
    attackPaths,
    protocol,
    language,
    generatedProperties,
    metadata: {
      stages,
      toolsAvailable,
      chainName: chain.name,
      vm: input.asset.vm,
      ethicalConstraints: ethicalConstraints(),
    },
  };
}
