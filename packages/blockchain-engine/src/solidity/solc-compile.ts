import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runTool } from "../adapters/tool-runner.js";
import type { SolcStandardJsonOutput } from "./solc-ast.js";

export interface SolcCompileRequest {
  files: { path: string; content: string }[];
  timeoutMs?: number;
}

export interface SolcCompileResult {
  available: boolean;
  output: SolcStandardJsonOutput | null;
  solcVersion?: string;
  detail?: string;
}

function safeFileName(path: string): string {
  return path.replace(/[^\w./\\-]+/g, "_").replace(/^\//, "").split(/[/\\]/).pop() ?? "Contract.sol";
}

function standardJsonInput(files: { path: string; content: string }[]): string {
  const sources: Record<string, { content: string }> = {};
  for (const file of files) {
    sources[file.path.replace(/\\/g, "/")] = { content: file.content.replace(/\r\n/g, "\n") };
  }
  return JSON.stringify({
    language: "Solidity",
    sources,
    settings: {
      optimizer: { enabled: false },
      viaIR: false,
      outputSelection: {
        "*": {
          "": ["ast"],
        },
      },
    },
  });
}

function parseVersion(text: string): string | undefined {
  const match = text.match(/Version:\s*([0-9]+\.[0-9]+\.[0-9]+[^\s]*)/i) ?? text.match(/\b(0\.\d+\.\d+\+commit\.[0-9a-f]+)/);
  return match?.[1];
}

export async function compileSolcStandardJson(req: SolcCompileRequest): Promise<SolcCompileResult> {
  if (req.files.length === 0) {
    return { available: false, output: null, detail: "no-source" };
  }
  const dir = await mkdtemp(join(tmpdir(), "omnivigil-solc-"));
  try {
    for (const file of req.files) {
      await writeFile(join(dir, safeFileName(file.path)), file.content.replace(/\r\n/g, "\n"), "utf8");
    }
    let versionProbe;
    try {
      versionProbe = await runTool("solc", ["--version"], { cwd: dir, timeoutMs: 8_000 });
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      return { available: false, output: null, solcVersion: "missing", detail: message.slice(0, 200) };
    }
    const solcVersion = parseVersion(`${versionProbe.stdout}\n${versionProbe.stderr}`);
    if (!versionProbe.available || versionProbe.detail === "not-installed") {
      return { available: false, output: null, solcVersion: "missing", detail: "solc-missing" };
    }
    const input = standardJsonInput(req.files);
    let result;
    try {
      result = await runTool("solc", ["--standard-json"], {
        cwd: dir,
        timeoutMs: req.timeoutMs ?? 45_000,
        stdin: input,
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      return { available: false, output: null, solcVersion: solcVersion ?? "missing", detail: message.slice(0, 200) };
    }
    if (!result.available) {
      return { available: false, output: null, solcVersion: solcVersion ?? "missing", detail: result.detail ?? "solc-unavailable" };
    }
    try {
      const output = JSON.parse(result.stdout) as SolcStandardJsonOutput;
      return { available: true, output, solcVersion, detail: "ok" };
    } catch {
      return {
        available: true,
        output: null,
        solcVersion,
        detail: "solc-json-parse-failed",
      };
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}
