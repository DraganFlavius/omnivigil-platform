export { correlate } from "./pipeline.js";
export { deduplicate } from "./dedup.js";
export { clusterFindings } from "./cluster.js";
export { buildAttackGraphs } from "./graph.js";
export { enrichFinding } from "./enrich.js";
export { fingerprint, clusterKey, locationKey } from "./fingerprint.js";

export type {
  NormalizedFinding,
  ActionableFinding,
  FindingCluster,
  CorrelatedAttackPath,
  CorrelationResult,
  EngineFamily,
} from "./types.js";
