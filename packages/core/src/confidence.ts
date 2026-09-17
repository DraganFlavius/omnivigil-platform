/**
 * AI confidence is stored as an integer 0–100 on Finding.confidence and as a
 * unit interval 0.0–1.0 on Finding.confidenceScore (and evidence.confidenceScore).
 */

export function clampUnitInterval(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.min(1, Math.max(0, value));
}

export function clampPercent(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.min(100, Math.max(0, Math.round(value)));
}

/** Convert integer 0–100 confidence into a 0.0–1.0 AI score. */
export function confidenceScoreFrom(confidence: number): number {
  return Math.round(clampUnitInterval(confidence / 100) * 1000) / 1000;
}

export function confidenceFromScore(score: number): number {
  return clampPercent(clampUnitInterval(score) * 100);
}

export function readConfidenceScore(
  confidence: number,
  evidence?: Record<string, unknown> | null,
): number {
  const raw = evidence?.confidenceScore;
  if (typeof raw === "number" && Number.isFinite(raw)) {
    return Math.round(clampUnitInterval(raw) * 1000) / 1000;
  }
  return confidenceScoreFrom(confidence);
}
