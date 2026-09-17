export const ENGINE_ID = "blockchain" as const;
export { ENGINE_IMPLEMENTED } from "./engine.js";

export { BlockchainEngine, inputFromContractConfig, scanSoliditySource, sourcesFromConfig } from "./engine.js";
export { runPipeline, detectLanguage } from "./pipeline.js";
export { DETECTOR_CATALOG, CATALOG_BY_ID, catalogEntry } from "./catalog.js";
export { mergeFindings, scoreAgreement } from "./confidence.js";
export { parseSolidity, parseSources } from "./solidity/parser.js";
export { parseSolidityProject, regexFallbackParse } from "./solidity/parse-project.js";
export { contractsFromStandardJson, contractAndFunctionNamesFromAst } from "./solidity/solc-ast.js";
export { disassemble } from "./bytecode/disasm.js";
export { CHAINS, chainById } from "./chains/registry.js";
export { runAiAgents } from "./ai/agents.js";
export { generateProperties } from "./fuzzing/properties.js";
export { parseSlitherJson, parseAderyn, parseMythril } from "./adapters/external.js";
export { ethicalConstraints } from "./ethics.js";

export type {
  BlockchainScanInput,
  EngineScanResult,
  EngineFindingDraft,
  EngineAttackPath,
  SourceFile,
  OnChainSnapshot,
  ProtocolKind,
  LanguageId,
} from "./types.js";
export type { EnginePorts } from "./pipeline.js";
