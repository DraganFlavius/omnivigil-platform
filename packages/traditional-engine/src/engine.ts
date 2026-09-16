import type {
  ApiAssetConfig,
  InfrastructureAssetConfig,
  RepositoryAssetConfig,
  WebAppAssetConfig,
} from "@omnivigil/core";
import { runPipeline, type EnginePorts } from "./pipeline.js";
import type { SourceFile, TraditionalScanInput, TraditionalScanResult } from "./types.js";
import { TRADITIONAL_ASSET_TYPES } from "./types.js";

export const ENGINE_ID = "traditional" as const;
export const ENGINE_IMPLEMENTED = true;

export { TRADITIONAL_ASSET_TYPES };

export class TraditionalEngine {
  constructor(private readonly ports: EnginePorts = {}) {}

  async scan(input: TraditionalScanInput): Promise<TraditionalScanResult> {
    return runPipeline(input, this.ports);
  }
}

export function sourcesFromRecord(record?: Record<string, string>): SourceFile[] {
  if (!record) return [];
  return Object.entries(record).map(([path, content]) => ({ path, content }));
}

export function inputFromWebApp(name: string, config: WebAppAssetConfig): TraditionalScanInput {
  return {
    asset: { name, type: "web_app", baseUrl: config.baseUrl, environment: config.environment },
    sources: sourcesFromRecord(config.sources),
  };
}

export function inputFromApi(name: string, config: ApiAssetConfig): TraditionalScanInput {
  return {
    asset: { name, type: "api", baseUrl: config.baseUrl },
    sources: sourcesFromRecord(config.sources),
    openApi: config.openApiDocument,
    graphqlSdl: config.graphqlSdl,
  };
}

export function inputFromRepository(name: string, config: RepositoryAssetConfig): TraditionalScanInput {
  return {
    asset: { name, type: "repository" },
    sources: sourcesFromRecord(config.sources),
    userStories: config.userStories,
    documentation: config.documentation,
  };
}

export function inputFromInfrastructure(
  name: string,
  config: InfrastructureAssetConfig,
): TraditionalScanInput {
  return {
    asset: { name, type: "infrastructure" },
    sources: sourcesFromRecord(config.sources),
  };
}

export async function scanTraditionalSources(
  sources: SourceFile[],
  extras?: Partial<TraditionalScanInput>,
  ports?: EnginePorts,
): Promise<TraditionalScanResult> {
  const { sources: extraSources, asset, ...rest } = extras ?? {};
  return new TraditionalEngine({ skipExternalTools: true, ...ports }).scan({
    asset: asset ?? { name: "fixture", type: "repository" },
    sources: extraSources ?? sources,
    ...rest,
  });
}
