import type { Severity } from "@omnivigil/core";
import { CATALOG_BY_ID } from "./catalog.js";
import type { EngineFindingDraft, TraditionalEngineId } from "./types.js";

export function clamp(n: number, min = 0, max = 100): number {
  return Math.max(min, Math.min(max, Math.round(n)));
}

/** Regex/IR-lite JS/TS matches are not TypeScript-compiler-API verified. */
export const REGEX_PARSER_CONFIDENCE_CAP = 75;

export function findingParser(evidence: Record<string, unknown> | undefined): string | undefined {
  const parser = evidence?.parser;
  return typeof parser === "string" ? parser : undefined;
}

export function capUnverifiedParserConfidence(confidence: number, parser?: string): number {
  if (parser === "ts-ast") return clamp(confidence);
  if (parser === "regex-fallback") return clamp(Math.min(confidence, REGEX_PARSER_CONFIDENCE_CAP));
  return clamp(confidence);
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
      const engines = [...new Set<TraditionalEngineId>([...existing.engines, ...finding.engines])];
      const parser =
        findingParser(finding.evidence) === "ts-ast" || findingParser(existing.evidence) === "ts-ast"
          ? "ts-ast"
          : findingParser(finding.evidence) ?? findingParser(existing.evidence);
      const confidence = capUnverifiedParserConfidence(
        scoreAgreement(Math.max(existing.confidence, finding.confidence), engines.length),
        parser,
      );
      map.set(key, {
        ...existing,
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
          ...(parser ? { parser } : {}),
        },
      });
    }
  }
  return [...map.values()].map((finding) => {
    const catalog = CATALOG_BY_ID.get(finding.detectorId);
    const parser = findingParser(finding.evidence);
    const confidence = capUnverifiedParserConfidence(
      scoreAgreement(finding.confidence, finding.engines.length),
      parser,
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
        ...(parser ? { parser } : {}),
      },
    };
  });
}
