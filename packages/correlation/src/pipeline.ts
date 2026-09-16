import { clusterFindings } from "./cluster.js";
import { deduplicate } from "./dedup.js";
import { enrichFinding } from "./enrich.js";
import { buildAttackGraphs } from "./graph.js";
import type { ActionableFinding, CorrelatedAttackPath, CorrelationResult, NormalizedFinding } from "./types.js";

export interface CorrelateOptions {
  refine?: (finding: NormalizedFinding) => { ownerAction: string; patchSnippet: string | null; confidence?: number; falsePositiveProbability?: number };
  enginePaths?: CorrelatedAttackPath[];
}

export function correlate(findings: NormalizedFinding[], options: CorrelateOptions = {}): CorrelationResult {
  const deduped = deduplicate(findings);
  const clusters = clusterFindings(deduped);
  const actionable: ActionableFinding[] = deduped.map((finding) => {
    const refined = options.refine?.(finding) ?? {
      ownerAction: finding.recommendation,
      patchSnippet: null,
    };
    const withConfidence: NormalizedFinding = {
      ...finding,
      confidence: refined.confidence ?? finding.confidence,
      falsePositiveProbability: refined.falsePositiveProbability ?? finding.falsePositiveProbability,
    };
    return enrichFinding(withConfidence, refined.ownerAction, refined.patchSnippet);
  });
  const attackPaths = buildAttackGraphs(deduped, options.enginePaths);
  return { findings: actionable, clusters, attackPaths };
}
