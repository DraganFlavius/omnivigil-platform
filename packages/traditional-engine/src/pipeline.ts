import type {
  EngineFindingDraft,
  ExternalToolAdapter,
  SourceFile,
  StageReport,
  TraditionalScanInput,
  TraditionalScanResult,
} from "./types.js";
import { mergeFindings } from "./confidence.js";
import { ethicalConstraints, sanitizeResultFindings } from "./ethics.js";
import { detectLanguages } from "./languages.js";
import { runSast } from "./sast/index.js";
import type { AnalysisCache } from "@omnivigil/platform";
import { scanAdvisories } from "./sca/advisories.js";
import { scanLicenses } from "./sca/licenses.js";
import { analyzeOpenApi } from "./api/openapi.js";
import { analyzeGraphql } from "./api/graphql.js";
import { runIac } from "./iac/index.js";
import { dastSkeleton } from "./dast/skeleton.js";
import { runAiAgents } from "./ai/agents.js";
import { correlateCrossDomain, extraAttackPaths } from "./graph/cross-domain.js";
import {
  checkovAdapter,
  codeqlAdapter,
  nucleiAdapter,
  osvAdapter,
  semgrepAdapter,
  trivyAdapter,
  zapAdapter,
} from "./adapters/external.js";

export interface EnginePorts {
  semgrep?: ExternalToolAdapter;
  codeql?: ExternalToolAdapter;
  trivy?: ExternalToolAdapter;
  checkov?: ExternalToolAdapter;
  nuclei?: ExternalToolAdapter;
  zap?: ExternalToolAdapter;
  osv?: ExternalToolAdapter;
  skipExternalTools?: boolean;
  skipTsAst?: boolean;
  cache?: AnalysisCache;
}

function timed(): { done: (status: StageReport["status"], detail?: string) => StageReport } {
  const start = Date.now();
  return {
    done: (status, detail) => ({ status, durationMs: Date.now() - start, detail }),
  };
}

function collectOpenApi(input: TraditionalScanInput, files: SourceFile[]): string | undefined {
  if (input.openApi) return input.openApi;
  const file = files.find(
    (f) => /openapi|swagger/i.test(f.path) || /["']openapi["']\s*:/.test(f.content),
  );
  return file?.content;
}

export async function runPipeline(
  input: TraditionalScanInput,
  ports: EnginePorts = {},
): Promise<TraditionalScanResult> {
  const files = [...(input.sources ?? [])];
  const hasWork =
    files.length > 0 ||
    Boolean(input.openApi) ||
    Boolean(input.graphqlSdl) ||
    Boolean(input.userStories) ||
    Boolean(input.asset.baseUrl) ||
    (input.relatedBlockchainFindings?.length ?? 0) > 0;
  if (!hasWork) {
    throw new Error("traditional scan requires sources, OpenAPI/GraphQL, user stories, or a baseUrl");
  }

  const stages: Record<string, StageReport> = {};
  const toolsAvailable: Record<string, boolean> = {};
  const languages = detectLanguages(files);

  const tSast = timed();
  const sastCompute = () => runSast(files, { skipTsAst: ports.skipTsAst });
  const sast = ports.cache
    ? ports.cache.wrap(
        "ast",
        files.map((f) => `${f.path}\n${f.content}`),
        sastCompute,
      )
    : sastCompute();
  const tsAst = sast.some((f) => f.evidence.parser === "ts-ast");
  stages.sast = tSast.done("completed", `${sast.length} findings parser=${tsAst ? "ts-ast" : "regex-fallback"}`);

  const tSca = timed();
  const scaKey = files.filter((f) => /package\.json|yarn\.lock|pnpm-lock|requirements|go\.mod|pom\.xml|Cargo\.toml/.test(f.path));
  const scaCompute = () => [...scanAdvisories(files), ...scanLicenses(files)];
  const sca = ports.cache
    ? ports.cache.wrap(
        "deps",
        scaKey.map((f) => `${f.path}\n${f.content}`),
        scaCompute,
      )
    : scaCompute();
  stages.sca = tSca.done("completed", `${sca.length} findings`);

  const tApi = timed();
  const spec = collectOpenApi(input, files);
  const api = [
    ...(spec ? analyzeOpenApi(spec, files.find((f) => f.content === spec)?.path ?? "openapi.json") : []),
    ...analyzeGraphql(files, input.graphqlSdl),
  ];
  stages.api = tApi.done("completed", `${api.length} findings`);

  const tIac = timed();
  const iac = runIac(files);
  stages.iac = tIac.done("completed", `${iac.length} findings`);

  const tDast = timed();
  const dast = dastSkeleton(input);
  stages.dast = tDast.done(dast.length ? "completed" : "skipped", "passive-only");

  const runAdapter = async (key: string, adapter: ExternalToolAdapter | undefined) => {
    const t = timed();
    if (!adapter || ports.skipExternalTools) {
      stages[key] = t.done("skipped", ports.skipExternalTools ? "skipExternalTools" : "disabled");
      toolsAvailable[key] = false;
      return [] as EngineFindingDraft[];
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

  const semgrepF = await runAdapter("semgrep", ports.semgrep ?? semgrepAdapter);
  const codeqlF = await runAdapter("codeql", ports.codeql ?? codeqlAdapter);
  const trivyF = await runAdapter("trivy", ports.trivy ?? trivyAdapter);
  const checkovF = await runAdapter("checkov", ports.checkov ?? checkovAdapter);
  const nucleiF = await runAdapter("nuclei", ports.nuclei ?? nucleiAdapter);
  const zapF = await runAdapter("zap", ports.zap ?? zapAdapter);
  const osvF = await runAdapter("osv", ports.osv ?? osvAdapter);

  const tXd = timed();
  const cross = correlateCrossDomain(files, input.relatedContracts, input.relatedBlockchainFindings);
  stages.crossDomain = tXd.done("completed");

  const merged = mergeFindings([
    sast,
    sca,
    api,
    iac,
    dast,
    semgrepF,
    codeqlF,
    trivyF,
    checkovF,
    nucleiF,
    zapF,
    osvF,
    cross.findings,
  ]);

  const tAi = timed();
  const ai = runAiAgents(merged, {
    input,
    sourcePreview: files.map((f) => f.content).join("\n").slice(0, 24_000),
  });
  stages.ai = tAi.done("completed");

  const findings = sanitizeResultFindings(mergeFindings([ai.findings]));
  const attackPaths = [...ai.attackPaths, ...cross.paths, ...extraAttackPaths(findings)].slice(0, 16);

  return {
    engine: "traditional",
    findings,
    attackPaths,
    languages,
    metadata: {
      stages,
      toolsAvailable,
      assetType: input.asset.type,
      ethicalConstraints: ethicalConstraints(),
    },
  };
}
