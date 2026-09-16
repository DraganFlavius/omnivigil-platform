import { worseSeverity } from "./severity.js";
import { clusterKey } from "./fingerprint.js";
import type { FindingCluster, NormalizedFinding } from "./types.js";

export function clusterFindings(findings: NormalizedFinding[]): FindingCluster[] {
  const buckets = new Map<string, number[]>();
  findings.forEach((finding, index) => {
    const key = clusterKey(finding);
    const list = buckets.get(key) ?? [];
    list.push(index);
    buckets.set(key, list);
  });
  return [...buckets.entries()].map(([key, indexes]) => {
    const members = indexes.map((i) => findings[i]!);
    return {
      key,
      title: members[0]!.title,
      detectorIds: [...new Set(members.map((m) => m.detectorId))],
      findingIndexes: indexes,
      engines: [...new Set(members.map((m) => m.engine))],
      cweIds: [...new Set(members.flatMap((m) => m.cweIds))],
      severity: members.reduce((s, m) => worseSeverity(s, m.severity), members[0]!.severity),
    };
  });
}
