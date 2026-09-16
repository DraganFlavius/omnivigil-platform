import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { makeFinding, sourceLoc, contractLoc } from "../findings.js";
import type { BlockchainScanInput, EngineFindingDraft, ExternalToolAdapter, ToolRunResult } from "../types.js";
import { runTool } from "./tool-runner.js";
import { clamp } from "../confidence.js";

const SLITHER_TO_DETECTOR: Record<string, string> = {
  "reentrancy-eth": "reentrancy-cei",
  "reentrancy-no-eth": "reentrancy-cei",
  "reentrancy-benign": "reentrancy-cei",
  "reentrancy-events": "reentrancy-cei",
  "reentrancy-unlimited-gas": "reentrancy-cei",
  "controlled-delegatecall": "delegatecall-untrusted",
  suicidal: "selfdestruct-reachable",
  "tx-origin": "tx-origin-auth",
  "unchecked-lowlevel": "unchecked-call-return",
  "unchecked-send": "unchecked-call-return",
  "arbitrary-send-eth": "access-control-missing",
  "unprotected-upgrade": "upgradeability-uninitialized",
};

function severityFromSlither(impact: string): EngineFindingDraft["severity"] {
  const v = impact.toLowerCase();
  if (v === "high") return "high";
  if (v === "medium") return "medium";
  if (v === "low") return "low";
  if (v === "informational") return "info";
  return "medium";
}

async function withTempSources(input: BlockchainScanInput, fn: (dir: string) => Promise<ToolRunResult>) {
  const files = input.sources ?? [];
  if (files.length === 0) {
    return { available: false, findings: [], detail: "no-source" };
  }
  const dir = await mkdtemp(join(tmpdir(), "omnivigil-bc-"));
  try {
    for (const file of files) {
      const safe = file.path.replace(/[^\w./\\-]+/g, "_").replace(/^\//, "");
      await writeFile(join(dir, safe.split(/[/\\]/).pop() ?? "Contract.sol"), file.content, "utf8");
    }
    return await fn(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

export const slitherAdapter: ExternalToolAdapter = {
  name: "slither",
  async run(input) {
    return withTempSources(input, async (dir) => {
      const result = await runTool("slither", [dir, "--json", "-"], { cwd: dir, timeoutMs: 90_000 });
      if (!result.available) {
        return { available: false, findings: [], detail: result.detail ?? "not-installed" };
      }
      const findings = parseSlitherJson(result.stdout, input);
      return { available: true, findings, rawSummary: `slither findings ${findings.length}` };
    });
  },
};

export function parseSlitherJson(stdout: string, input: BlockchainScanInput): EngineFindingDraft[] {
  let parsed: {
    results?: {
      detectors?: Array<{
        check?: string;
        impact?: string;
        confidence?: string;
        description?: string;
        elements?: Array<{ source_mapping?: { filename_relative?: string; lines?: number[] } }>;
      }>;
    };
  };
  try {
    parsed = JSON.parse(stdout) as typeof parsed;
  } catch {
    return [];
  }
  const detectors = parsed.results?.detectors ?? [];
  const findings: EngineFindingDraft[] = [];
  for (const det of detectors) {
    const mapped = SLITHER_TO_DETECTOR[det.check ?? ""] ?? "access-control-missing";
    if (!SLITHER_TO_DETECTOR[det.check ?? ""] && !/reentrancy|delegate|origin|suicidal|uncheck/i.test(det.check ?? "")) {
      // Keep high-signal mappings only to avoid flooding with informational detectors.
      if ((det.impact ?? "").toLowerCase() !== "high" && (det.impact ?? "").toLowerCase() !== "medium") {
        continue;
      }
    }
    const el = det.elements?.[0]?.source_mapping;
    const filePath = el?.filename_relative ?? input.sources?.[0]?.path ?? "unknown.sol";
    const line = el?.lines?.[0] ?? 1;
    const loc = input.sources?.length
      ? sourceLoc(filePath, line, line)
      : contractLoc(input.asset.chainId, input.asset.address);
    const confWord = (det.confidence ?? "medium").toLowerCase();
    const confidence = confWord === "high" ? 86 : confWord === "low" ? 55 : 72;
    try {
      findings.push(
        makeFinding({
          detectorId: mapped,
          location: loc,
          engines: ["slither"],
          confidence: clamp(confidence),
          severity: severityFromSlither(det.impact ?? "medium"),
          description: (det.description ?? det.check ?? "Slither detector").slice(0, 4000),
          evidence: { slitherCheck: det.check, source: "slither" },
        }),
      );
    } catch {
      // skip unmapped
    }
  }
  return findings;
}

export const aderynAdapter: ExternalToolAdapter = {
  name: "aderyn",
  async run(input) {
    return withTempSources(input, async (dir) => {
      const result = await runTool("aderyn", [dir, "--output", "-"], { cwd: dir, timeoutMs: 90_000 });
      if (!result.available) {
        return { available: false, findings: [], detail: result.detail ?? "not-installed" };
      }
      const findings = parseAderyn(result.stdout, input);
      return { available: true, findings, rawSummary: `aderyn findings ${findings.length}` };
    });
  },
};

export function parseAderyn(stdout: string, input: BlockchainScanInput): EngineFindingDraft[] {
  const findings: EngineFindingDraft[] = [];
  try {
    const parsed = JSON.parse(stdout) as {
      high_issues?: { issues?: Array<{ title?: string; description?: string; source_file_path?: string; line_no?: number }> };
      medium_issues?: { issues?: Array<{ title?: string; description?: string; source_file_path?: string; line_no?: number }> };
    };
    const highs = parsed.high_issues?.issues ?? [];
    const meds = parsed.medium_issues?.issues ?? [];
    for (const issue of [...highs.map((i) => ({ ...i, sev: "high" as const })), ...meds.map((i) => ({ ...i, sev: "medium" as const }))]) {
      const title = (issue.title ?? "").toLowerCase();
      let detectorId = "access-control-missing";
      if (title.includes("reentr")) detectorId = "reentrancy-cei";
      else if (title.includes("delegate")) detectorId = "delegatecall-untrusted";
      else if (title.includes("origin")) detectorId = "tx-origin-auth";
      const filePath = issue.source_file_path ?? input.sources?.[0]?.path ?? "unknown.sol";
      const line = issue.line_no ?? 1;
      findings.push(
        makeFinding({
          detectorId,
          location: sourceLoc(filePath, line, line),
          engines: ["aderyn"],
          severity: issue.sev,
          description: (issue.description ?? issue.title ?? "Aderyn finding").slice(0, 4000),
          evidence: { source: "aderyn", title: issue.title },
        }),
      );
    }
  } catch {
    return [];
  }
  return findings;
}

export const mythrilAdapter: ExternalToolAdapter = {
  name: "mythril",
  async run(input) {
    return withTempSources(input, async (dir) => {
      const file = input.sources?.[0]?.path.split(/[/\\]/).pop() ?? "Contract.sol";
      const result = await runTool(
        "myth",
        ["analyze", join(dir, file), "--execution-timeout", "30", "-o", "json"],
        { cwd: dir, timeoutMs: 60_000 },
      );
      if (!result.available) {
        return { available: false, findings: [], detail: result.detail ?? "not-installed" };
      }
      return { available: true, findings: parseMythril(result.stdout, input), rawSummary: "mythril" };
    });
  },
};

export function parseMythril(stdout: string, input: BlockchainScanInput): EngineFindingDraft[] {
  try {
    const parsed = JSON.parse(stdout) as {
      issues?: Array<{ title?: string; description?: string; swc_id?: string; severity?: string; lineno?: number }>;
    };
    return (parsed.issues ?? []).map((issue) => {
      const swc = issue.swc_id ?? "";
      let detectorId = "access-control-missing";
      if (swc === "107") detectorId = "reentrancy-cei";
      else if (swc === "112") detectorId = "delegatecall-untrusted";
      else if (swc === "106") detectorId = "selfdestruct-reachable";
      else if (swc === "115") detectorId = "tx-origin-auth";
      else if (swc === "104") detectorId = "unchecked-call-return";
      return makeFinding({
        detectorId,
        location: sourceLoc(input.sources?.[0]?.path ?? "Contract.sol", issue.lineno ?? 1, issue.lineno ?? 1),
        engines: ["mythril"],
        description: (issue.description ?? issue.title ?? "Mythril issue").slice(0, 4000),
        evidence: { source: "mythril", swc: issue.swc_id, title: issue.title },
      });
    });
  } catch {
    return [];
  }
}

export const halmosAdapter: ExternalToolAdapter = {
  name: "halmos",
  async run(input) {
    if (!input.sources?.length) return { available: false, findings: [], detail: "no-source" };
    const result = await runTool("halmos", ["--help"], { timeoutMs: 8_000 });
    if (!result.available) return { available: false, findings: [], detail: "not-installed" };
    return {
      available: true,
      findings: [],
      rawSummary: "halmos present; invariant files generated for the owner to run (see generatedProperties)",
      detail: "symbolic-lite-hook",
    };
  },
};
