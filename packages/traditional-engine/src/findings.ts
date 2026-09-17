import type { FindingLocation, Severity } from "@omnivigil/core";
import { catalogEntry } from "./catalog.js";
import { capUnverifiedParserConfidence, clamp } from "./confidence.js";
import type { EngineFindingDraft, Hit, TraditionalEngineId } from "./types.js";

export interface FindingInit {
  detectorId: string;
  location: FindingLocation;
  evidence?: Record<string, unknown>;
  engines?: TraditionalEngineId[];
  title?: string;
  description?: string;
  impact?: string;
  recommendation?: string;
  severity?: Severity;
  confidence?: number;
  snippet?: string;
}

export function makeFinding(init: FindingInit): EngineFindingDraft {
  const meta = catalogEntry(init.detectorId);
  const parser = typeof init.evidence?.parser === "string" ? init.evidence.parser : undefined;
  const confidence = capUnverifiedParserConfidence(clamp(init.confidence ?? meta.defaultConfidence), parser);
  return {
    detectorId: init.detectorId,
    title: init.title ?? meta.name,
    description: init.description ?? meta.summary,
    severity: init.severity ?? meta.defaultSeverity,
    confidence,
    cweIds: [...meta.cweIds],
    swcIds: [...meta.swcIds],
    owaspCategories: [...meta.owasp],
    location: init.location,
    impact: init.impact ?? meta.summary,
    recommendation:
      init.recommendation ??
      "Remediate on the server, add regression tests, and re-scan. OmniVigil does not generate exploits.",
    references: [...meta.references],
    falsePositiveProbability: clamp(100 - confidence),
    engines: init.engines ?? ["omnivigil-sast"],
    evidence: {
      detectorId: init.detectorId,
      snippet: init.snippet,
      ...init.evidence,
    },
  };
}

export function sourceLoc(filePath: string, startLine: number, endLine: number): FindingLocation {
  return {
    kind: "source",
    filePath,
    startLine: Math.max(1, startLine),
    endLine: Math.max(startLine, endLine),
  };
}

export function snippet(source: string, startLine: number, endLine: number, max = 1800): string {
  const lines = source.split(/\r?\n/);
  const from = Math.max(0, startLine - 1);
  const to = Math.min(lines.length, Math.max(startLine, endLine));
  return lines.slice(from, to).join("\n").slice(0, max);
}

export function findingsFromHits(hits: Hit[]): EngineFindingDraft[] {
  return hits.map((hit) =>
    makeFinding({
      detectorId: hit.detectorId,
      location: sourceLoc(hit.filePath, hit.startLine, hit.endLine),
      snippet: hit.snippet,
      engines: hit.engines ?? ["omnivigil-sast"],
      confidence: hit.confidence,
      evidence: {
        ...(hit.detail ? { detail: hit.detail } : {}),
        ...(hit.parser ? { parser: hit.parser } : {}),
      },
      description: hit.detail,
    }),
  );
}

export function lineAt(source: string, index: number): number {
  let line = 1;
  const limit = Math.min(index, source.length);
  for (let i = 0; i < limit; i += 1) {
    if (source[i] === "\n") line += 1;
  }
  return line;
}
