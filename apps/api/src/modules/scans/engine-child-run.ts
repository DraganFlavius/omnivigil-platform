import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync, mkdtempSync } from "node:fs";
import { join } from "node:path";
import { AppError, type Asset } from "@omnivigil/core";
import { engineChildEnv, runEngineChildNode, sandboxWorkRoot } from "@omnivigil/sandbox";
import type { EngineJobResult } from "@omnivigil/orchestrator";
import {
  engineChildJobSchema,
  engineChildOutputSchema,
  type EngineChildJob,
  type EngineChildOutput,
} from "../../engine-child-protocol";

const MAX_FINDINGS_FILE_BYTES = 8_000_000;

export function engineChildScriptPath(): string {
  return join(__dirname, "..", "..", "engine-child.js");
}

export function listEngineChildEnvKeys(env = engineChildEnv()): string[] {
  return Object.keys(env).sort();
}

function leanAsset(asset: Asset): EngineChildJob["asset"] {
  return {
    id: asset.id,
    tenantId: asset.tenantId,
    projectId: asset.projectId,
    name: asset.name,
    type: asset.type,
    config: asset.config as unknown as Record<string, unknown>,
    chainId: asset.chainId,
    address: asset.address,
  };
}

export function parseEngineChildOutputFile(filePath: string): EngineChildOutput {
  let raw: string;
  try {
    raw = readFileSync(filePath, "utf8");
  } catch {
    throw new AppError("unprocessable", "engine child produced no findings file", {
      scanErrorCode: "scan_invalid_output",
    });
  }
  if (Buffer.byteLength(raw, "utf8") > MAX_FINDINGS_FILE_BYTES) {
    throw new AppError("unprocessable", "engine child findings file exceeds size limit", {
      scanErrorCode: "scan_invalid_output",
    });
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new AppError("unprocessable", "engine child wrote invalid findings JSON", {
      scanErrorCode: "scan_invalid_output",
    });
  }
  const result = engineChildOutputSchema.safeParse(parsed);
  if (!result.success) {
    throw new AppError("unprocessable", "engine child findings JSON failed validation", {
      scanErrorCode: "scan_invalid_output",
    });
  }
  return result.data;
}

export async function runAssetInEngineChild(args: {
  tenantId: string;
  scanId: string;
  engine: "blockchain" | "traditional";
  asset: Asset;
  rpcUrl?: string | null;
  bytecodeHash?: string | null;
  relatedContracts?: EngineChildJob["relatedContracts"];
  relatedBlockchainFindings?: EngineChildJob["relatedBlockchainFindings"];
  scriptPath?: string;
}): Promise<EngineJobResult> {
  const scriptPath = args.scriptPath ?? engineChildScriptPath();
  if (!existsSync(scriptPath)) {
    throw new AppError(
      "internal",
      `engine child script missing at ${scriptPath}; refusing in-process engines`,
    );
  }
  const root = sandboxWorkRoot();
  mkdirSync(root, { recursive: true, mode: 0o700 });
  const dir = mkdtempSync(join(root, "engine-job-"));
  try {
    try {
      chmodSync(dir, 0o700);
    } catch {
      // Windows may ignore chmod; directory is still a private mkdtemp.
    }
    const jobPath = join(dir, "job.json");
    const outputPath = join(dir, "findings.json");
    const job = engineChildJobSchema.parse({
      tenantId: args.tenantId,
      scanId: args.scanId,
      engine: args.engine,
      asset: leanAsset(args.asset),
      rpcUrl: args.rpcUrl ?? null,
      bytecodeHash: args.bytecodeHash ?? null,
      relatedContracts: args.relatedContracts,
      relatedBlockchainFindings: args.relatedBlockchainFindings,
      outputPath,
    });
    writeFileSync(jobPath, JSON.stringify(job), { encoding: "utf8", mode: 0o600 });
    const spawned = await runEngineChildNode(scriptPath, jobPath, { cwd: dir });
    if (spawned.detail === "timeout") {
      throw new AppError("internal", "engine child timed out", { scanErrorCode: "scan_timeout" });
    }
    if (!spawned.available) {
      throw new AppError("internal", "engine child spawn failed", { scanErrorCode: "scan_child_exit" });
    }
    if (spawned.code !== 0) {
      throw new AppError("internal", "engine child exited with a non-zero status", {
        scanErrorCode: "scan_child_exit",
        exitCode: spawned.code,
      });
    }
    const output = parseEngineChildOutputFile(outputPath);
    return {
      engine: args.engine,
      asset: args.asset,
      findings: output.findings,
      attackPaths: output.attackPaths,
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
