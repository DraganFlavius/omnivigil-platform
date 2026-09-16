import { worseSeverity } from "./severity.js";
import { fingerprint } from "./fingerprint.js";
import type { NormalizedFinding } from "./types.js";

const AGREEMENT_BONUS = 12;

export function deduplicate(findings: NormalizedFinding[]): NormalizedFinding[] {
  const map = new Map<string, NormalizedFinding>();
  for (const finding of findings) {
    const key = fingerprint(finding);
    const existing = map.get(key);
    if (!existing) {
      map.set(key, { ...finding, engines: [...new Set(finding.engines)] });
      continue;
    }
    const engines = [...new Set([...existing.engines, ...finding.engines])];
    const extra = Math.max(0, engines.length - 1) * AGREEMENT_BONUS;
    map.set(key, {
      ...existing,
      engines,
      engine: existing.engine,
      severity: worseSeverity(existing.severity, finding.severity),
      confidence: Math.min(99, Math.max(existing.confidence, finding.confidence) + extra),
      cweIds: [...new Set([...existing.cweIds, ...finding.cweIds])],
      swcIds: [...new Set([...existing.swcIds, ...finding.swcIds])],
      owaspCategories: [...new Set([...existing.owaspCategories, ...finding.owaspCategories])],
      description:
        existing.description.length >= finding.description.length ? existing.description : finding.description,
      evidence: {
        ...existing.evidence,
        ...finding.evidence,
        agreement: engines.length,
        engines,
      },
      falsePositiveProbability: Math.max(0, Math.min(existing.falsePositiveProbability, finding.falsePositiveProbability)),
    });
  }
  return [...map.values()];
}
