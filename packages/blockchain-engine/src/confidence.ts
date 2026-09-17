import type { Severity } from "@omnivigil/core";
import { CATALOG_BY_ID } from "./catalog.js";
import type { EngineFindingDraft, EngineId } from "./types.js";

export function clamp(n: number, min = 0, max = 100): number {
  return Math.max(min, Math.min(max, Math.round(n)));
}

/** Regex/IR-lite Solidity matches are not solc-AST verified. */
export const REGEX_PARSER_CONFIDENCE_CAP = 75;

const AST_ENGINES = new Set(["slither", "aderyn", "mythril", "halmos"]);

export function findingParser(evidence: Record<string, unknown> | undefined): string | undefined {
  const parser = evidence?.parser;
  return typeof parser === "string" ? parser : undefined;
}

export function capUnverifiedParserConfidence(
  confidence: number,
  engines: readonly string[] = [],
  parser?: string,
): number {
  if (parser === "solc-ast") return clamp(confidence);
  if (engines.some((engine) => AST_ENGINES.has(engine))) return clamp(confidence);
  return clamp(Math.min(confidence, REGEX_PARSER_CONFIDENCE_CAP));
}

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

export function worseSeverity(a: Severity, b: Severity): Severity {
  return SEVERITY_RANK[a] >= SEVERITY_RANK[b] ? a : b;
}

function locationKey(finding: EngineFindingDraft): string {
  const loc = finding.location;
  if (loc.kind === "source") {
    return `src:${loc.filePath}:${loc.startLine}:${loc.endLine}`;
  }
  return `ct:${loc.chainId}:${loc.address.toLowerCase()}:${loc.functionSelector ?? ""}`;
}

function mergeKey(finding: EngineFindingDraft): string {
  return `${finding.detectorId}|${locationKey(finding)}`;
}

export function scoreAgreement(baseConfidence: number, engineCount: number, aiDelta = 0): number {
  const extra = Math.max(0, engineCount - 1) * 12;
  const cap = engineCount >= 3 ? 99 : engineCount === 2 ? 94 : 88;
  return clamp(Math.min(cap, baseConfidence + extra + aiDelta));
}

export function mergeFindings(groups: EngineFindingDraft[][]): EngineFindingDraft[] {
  const map = new Map<string, EngineFindingDraft>();
  for (const group of groups) {
    for (const finding of group) {
      const key = mergeKey(finding);
      const existing = map.get(key);
      if (!existing) {
        map.set(key, {
          ...finding,
          engines: [...new Set(finding.engines)],
          evidence: {
            ...finding.evidence,
            engines: [...new Set(finding.engines)],
            agreement: finding.engines.length,
          },
        });
        continue;
      }
      const engines = [...new Set<EngineId>([...existing.engines, ...finding.engines])];
      const confidence = capUnverifiedParserConfidence(
        scoreAgreement(Math.max(existing.confidence, finding.confidence), engines.length),
        engines,
        findingParser(finding.evidence) === "solc-ast" || findingParser(existing.evidence) === "solc-ast"
          ? "solc-ast"
          : findingParser(finding.evidence),
      );
      map.set(key, {
        ...existing,
        title: existing.title,
        description:
          existing.description.length >= finding.description.length
            ? existing.description
            : finding.description,
        severity: worseSeverity(existing.severity, finding.severity),
        confidence,
        cweIds: [...new Set([...existing.cweIds, ...finding.cweIds])],
        swcIds: [...new Set([...existing.swcIds, ...finding.swcIds])],
        owaspCategories: [...new Set([...existing.owaspCategories, ...finding.owaspCategories])],
        engines,
        falsePositiveProbability: clamp(100 - confidence - 4),
        evidence: {
          ...existing.evidence,
          ...finding.evidence,
          engines,
          agreement: engines.length,
          mergedFrom: [existing.detectorId, finding.detectorId],
        },
      });
    }
  }
  return [...map.values()].map((finding) => {
    const catalog = CATALOG_BY_ID.get(finding.detectorId);
    const confidence = capUnverifiedParserConfidence(
      scoreAgreement(finding.confidence, finding.engines.length),
      finding.engines,
      findingParser(finding.evidence),
    );
    return {
      ...finding,
      confidence,
      falsePositiveProbability: clamp(
        Math.min(finding.falsePositiveProbability, catalog ? 100 - catalog.defaultConfidence : 40),
      ),
      evidence: {
        ...finding.evidence,
        agreement: finding.engines.length,
        engines: finding.engines,
      },
    };
  });
}
