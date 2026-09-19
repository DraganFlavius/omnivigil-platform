/**
 * Analysis engine child. No Prisma, Nest, JWT, or destination keys.
 * Parent writes a job JSON, this process writes findings JSON, then exits.
 */
import { readFileSync, writeFileSync } from "node:fs";
import {
  apiAssetConfigSchema,
  AppError,
  contractAssetConfigSchema,
  infrastructureAssetConfigSchema,
  repositoryAssetConfigSchema,
  webAppAssetConfigSchema,
} from "@omnivigil/core";
import { isDeniedChildEnvKey } from "@omnivigil/sandbox";
import { engineChildJobSchema, type EngineChildOutput } from "./engine-child-protocol";

function stripDeniedEnv(): void {
  for (const key of Object.keys(process.env)) {
    if (isDeniedChildEnvKey(key)) delete process.env[key];
  }
}

function skipExternal(): boolean {
  return process.env.OMNIVIGIL_SKIP_EXTERNAL_TOOLS === "true";
}

async function runJob(jobPath: string): Promise<EngineChildOutput> {
  const raw = JSON.parse(readFileSync(jobPath, "utf8"));
  const job = engineChildJobSchema.parse(raw);
  if (job.engine === "blockchain") {
    const { BlockchainEngine, inputFromContractConfig } = await import("@omnivigil/blockchain-engine");
    const parsed = contractAssetConfigSchema.safeParse(job.asset.config);
    if (!parsed.success) {
      throw new AppError("validation_error", `invalid contract config for asset ${job.asset.id}`);
    }
    const input = inputFromContractConfig(job.asset.name, parsed.data, {
      // Worker prefetches eth_getCode into config.bytecode. Never pass rpcUrl —
      // v1 forbids eth_call / eth_send* from the child.
    });
    if (
      (!input.sources || input.sources.length === 0) &&
      !input.bytecode &&
      !parsed.data.sourceLocator
    ) {
      throw new AppError(
        "validation_error",
        "contract asset needs sources, bytecode, or an allowlisted RPC for a blockchain scan",
      );
    }
    const result = await new BlockchainEngine({ skipExternalTools: skipExternal() }).scan(input);
    const hashEvidence =
      typeof job.bytecodeHash === "string" && /^[a-f0-9]{64}$/.test(job.bytecodeHash)
        ? { bytecodeHash: job.bytecodeHash }
        : {};
    return {
      findings: result.findings.map((finding) => ({
        detectorId: finding.detectorId,
        title: finding.title,
        description: finding.description,
        severity: finding.severity,
        confidence: finding.confidence,
        cweIds: finding.cweIds,
        swcIds: finding.swcIds,
        owaspCategories: finding.owaspCategories,
        location: finding.location,
        impact: finding.impact,
        recommendation: finding.recommendation,
        references: finding.references,
        evidence: { ...finding.evidence, ...hashEvidence, detectorId: finding.detectorId },
        falsePositiveProbability: finding.falsePositiveProbability,
        engines: finding.engines,
      })),
      attackPaths: result.attackPaths.map((path) => ({
        title: path.title,
        description: path.description,
        severity: path.severity,
        detectorIds: path.detectorIds,
        nodes: path.nodes,
        edges: path.edges,
      })),
    };
  }

  const {
    TraditionalEngine,
    inputFromApi,
    inputFromInfrastructure,
    inputFromRepository,
    inputFromWebApp,
  } = await import("@omnivigil/traditional-engine");
  const related = {
    relatedContracts: job.relatedContracts ?? [],
    relatedBlockchainFindings: job.relatedBlockchainFindings ?? [],
  };
  const asset = job.asset;
  let input;
  if (asset.type === "web_app") {
    const parsed = webAppAssetConfigSchema.safeParse(asset.config);
    if (!parsed.success) throw new AppError("validation_error", `invalid web_app config for asset ${asset.id}`);
    input = { ...inputFromWebApp(asset.name, parsed.data), ...related };
  } else if (asset.type === "api") {
    const parsed = apiAssetConfigSchema.safeParse(asset.config);
    if (!parsed.success) throw new AppError("validation_error", `invalid api config for asset ${asset.id}`);
    input = { ...inputFromApi(asset.name, parsed.data), ...related };
  } else if (asset.type === "repository") {
    const parsed = repositoryAssetConfigSchema.safeParse(asset.config);
    if (!parsed.success) throw new AppError("validation_error", `invalid repository config for asset ${asset.id}`);
    input = { ...inputFromRepository(asset.name, parsed.data), ...related };
  } else if (asset.type === "infrastructure") {
    const parsed = infrastructureAssetConfigSchema.safeParse(asset.config);
    if (!parsed.success) {
      throw new AppError("validation_error", `invalid infrastructure config for asset ${asset.id}`);
    }
    input = { ...inputFromInfrastructure(asset.name, parsed.data), ...related };
  } else {
    throw new AppError("validation_error", "unsupported asset type for traditional engine");
  }
  const result = await new TraditionalEngine({ skipExternalTools: skipExternal() }).scan(input);
  return {
    findings: result.findings.map((finding) => ({
      detectorId: finding.detectorId,
      title: finding.title,
      description: finding.description,
      severity: finding.severity,
      confidence: finding.confidence,
      cweIds: finding.cweIds,
      swcIds: finding.swcIds,
      owaspCategories: finding.owaspCategories,
      location: finding.location,
      impact: finding.impact,
      recommendation: finding.recommendation,
      references: finding.references,
      evidence: { ...finding.evidence, detectorId: finding.detectorId },
      falsePositiveProbability: finding.falsePositiveProbability,
      engines: finding.engines,
    })),
    attackPaths: result.attackPaths.map((path) => ({
      title: path.title,
      description: path.description,
      severity: path.severity,
      detectorIds: path.detectorIds,
      nodes: path.nodes,
      edges: path.edges,
    })),
  };
}

async function main(): Promise<void> {
  stripDeniedEnv();
  const jobPath = process.argv[2];
  if (!jobPath) {
    process.stderr.write("engine-child: missing job path\n");
    process.exit(1);
  }
  const output = await runJob(jobPath);
  const job = engineChildJobSchema.parse(JSON.parse(readFileSync(jobPath, "utf8")));
  writeFileSync(job.outputPath, JSON.stringify(output), "utf8");
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : String(error);
  process.stderr.write(`${message.slice(0, 2000)}\n`);
  process.exit(1);
});
