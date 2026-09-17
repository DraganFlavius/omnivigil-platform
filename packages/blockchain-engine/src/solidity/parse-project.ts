import { parseSources } from "./parser.js";
import { compileSolcStandardJson } from "./solc-compile.js";
import { compileErrorsTruncated, contractsFromStandardJson, type AstParseResult } from "./solc-ast.js";

export interface ParseProjectOptions {
  skipSolc?: boolean;
}

export function regexFallbackParse(
  files: { path: string; content: string }[],
  detail?: { solcVersion?: string; compileErrors?: string[] },
): AstParseResult {
  const contracts = parseSources(files).map((contract) => ({
    ...contract,
    parser: "regex-fallback" as const,
    solcVersion: detail?.solcVersion,
    astCompileOk: false,
  }));
  return {
    contracts,
    parser: "regex-fallback",
    solcVersion: detail?.solcVersion ?? "missing",
    compileErrors: detail?.compileErrors ?? [],
    astCompileOk: false,
  };
}

export async function parseSolidityProject(
  files: { path: string; content: string }[],
  opts: ParseProjectOptions = {},
): Promise<AstParseResult> {
  const skip =
    opts.skipSolc ||
    process.env.OMNIVIGIL_SKIP_EXTERNAL_TOOLS === "true" ||
    process.env.OMNIVIGIL_SKIP_EXTERNAL_TOOLS === "1";
  if (skip || files.length === 0) {
    return regexFallbackParse(files, { solcVersion: "missing" });
  }
  try {
    const compiled = await compileSolcStandardJson({ files });
    if (!compiled.available || !compiled.output) {
      return regexFallbackParse(files, {
        solcVersion: compiled.solcVersion ?? "missing",
        compileErrors: compiled.detail ? [compiled.detail] : [],
      });
    }
    const parsed = contractsFromStandardJson(compiled.output, files, compiled.solcVersion);
    if (!parsed.astCompileOk || parsed.contracts.length === 0) {
      return regexFallbackParse(files, {
        solcVersion: compiled.solcVersion ?? "missing",
        compileErrors: parsed.compileErrors.length > 0 ? parsed.compileErrors : compileErrorsTruncated(compiled.output),
      });
    }
    return parsed;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return regexFallbackParse(files, { solcVersion: "missing", compileErrors: [message.slice(0, 200)] });
  }
}

export function parseStageDetail(result: AstParseResult): string {
  const version = result.solcVersion ?? "missing";
  const errors = result.compileErrors.slice(0, 3).join("; ");
  const suffix = errors ? ` errors=${errors}` : "";
  return `parser=${result.parser} solcVersion=${version} contracts=${result.contracts.length}${suffix}`.slice(0, 500);
}
