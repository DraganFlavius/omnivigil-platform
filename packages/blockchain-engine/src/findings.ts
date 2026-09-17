import type { FindingLocation, Severity } from "@omnivigil/core";
import { catalogEntry } from "./catalog.js";
import { capUnverifiedParserConfidence, clamp } from "./confidence.js";
import type { EngineFindingDraft, EngineId } from "./types.js";

export interface FindingInit {
  detectorId: string;
  location: FindingLocation;
  evidence?: Record<string, unknown>;
  engines?: EngineId[];
  title?: string;
  description?: string;
  impact?: string;
  recommendation?: string;
  severity?: Severity;
  confidence?: number;
  functionName?: string;
  snippet?: string;
}

export function makeFinding(init: FindingInit): EngineFindingDraft {
  const meta = catalogEntry(init.detectorId);
  const engines = init.engines ?? ["omnivigil-static"];
  const parser = typeof init.evidence?.parser === "string" ? init.evidence.parser : undefined;
  const confidence = capUnverifiedParserConfidence(
    clamp(init.confidence ?? meta.defaultConfidence),
    engines,
    parser,
  );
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
      "Remediate the weakness and add owner-run invariant tests. OmniVigil does not generate exploits.",
    references: [...meta.references],
    falsePositiveProbability: clamp(100 - confidence),
    engines,
    evidence: {
      detectorId: init.detectorId,
      functionName: init.functionName,
      snippet: init.snippet,
      ...init.evidence,
    },
  };
}

export function sourceLoc(
  filePath: string,
  startLine: number,
  endLine: number,
): FindingLocation {
  return {
    kind: "source",
    filePath,
    startLine: Math.max(1, startLine),
    endLine: Math.max(startLine, endLine),
  };
}

export function contractLoc(
  chainId: number,
  address: string,
  functionSelector?: string,
): FindingLocation {
  const loc: FindingLocation = {
    kind: "contract",
    chainId,
    address: address.toLowerCase() as `0x${string}`,
  };
  if (functionSelector) {
    return { ...loc, functionSelector };
  }
  return loc;
}
