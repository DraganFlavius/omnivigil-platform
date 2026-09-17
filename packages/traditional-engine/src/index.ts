export const ENGINE_ID = "traditional" as const;
export { ENGINE_IMPLEMENTED, TRADITIONAL_ASSET_TYPES } from "./engine.js";

export {
  TraditionalEngine,
  inputFromWebApp,
  inputFromApi,
  inputFromRepository,
  inputFromInfrastructure,
  scanTraditionalSources,
  sourcesFromRecord,
} from "./engine.js";
export { runPipeline } from "./pipeline.js";
export { DETECTOR_CATALOG, CATALOG_BY_ID, catalogEntry } from "./catalog.js";
export { mergeFindings, scoreAgreement, REGEX_PARSER_CONFIDENCE_CAP } from "./confidence.js";
export { runSast } from "./sast/index.js";
export { walkTypeScript } from "./sast/typescript-walker.js";
export { parseJsModule } from "./js/parse.js";
export { walkPython, walkGo, walkJava } from "./sast/polyglot-walkers.js";
export { extractCalls } from "./sast/call-extractor.js";
export { scanAdvisories, EMBEDDED_ADVISORIES, isVersionBelow } from "./sca/advisories.js";
export { scanLicenses } from "./sca/licenses.js";
export { analyzeOpenApi } from "./api/openapi.js";
export { analyzeGraphql } from "./api/graphql.js";
export { runIac } from "./iac/index.js";
export { createIastCollector } from "./iast/hooks.js";
export { runAiAgents } from "./ai/agents.js";
export { correlateCrossDomain } from "./graph/cross-domain.js";
export {
  parseSemgrepJson,
  parseSarif,
  parseTrivy,
  parseCheckov,
  parseOsvJson,
  parseNucleiJson,
  parseZapAlerts,
} from "./adapters/external.js";
export { ethicalConstraints } from "./ethics.js";
export { detectLanguages, languageOf } from "./languages.js";
export { SEMGREP_CUSTOM_RULES_YAML, SEMGREP_OWASP_CONFIG } from "./rules/semgrep-rules.js";
export { CODEQL_QUERIES } from "./rules/codeql-queries.js";
export { NUCLEI_TEMPLATE_CATALOG } from "./rules/nuclei-templates.js";
export { CUSTOM_CHECKOV_POLICIES } from "./rules/checkov-policies.js";

export type {
  TraditionalScanInput,
  TraditionalScanResult,
  EngineFindingDraft,
  EngineAttackPath,
  SourceFile,
  TraditionalAssetType,
} from "./types.js";
export type { EnginePorts } from "./pipeline.js";
export type { ParsedModule, JsParserId } from "./js/ir.js";
