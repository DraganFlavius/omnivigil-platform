import type { AssetType, Severity } from "./enums.js";

const SEVERITY_IMPACT: Record<Severity, number> = {
  critical: 10,
  high: 8,
  medium: 5,
  low: 3,
  info: 1,
};

function clamp(n: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, Math.round(n)));
}

/**
 * Priority = Exploitability × Impact × Asset Criticality, scaled to 0–100.
 * Factors are integers 1–10. Max product 1000 → /10 = 100.
 */
export function computePriorityScore(
  exploitability: number,
  impact: number,
  assetCriticality: number,
): number {
  const e = clamp(exploitability, 1, 10);
  const i = clamp(impact, 1, 10);
  const c = clamp(assetCriticality, 1, 10);
  return clamp(Math.max(1, (e * i * c) / 10), 0, 100);
}

export function exploitabilityFromConfidence(confidence: number): number {
  return clamp(confidence / 10, 1, 10);
}

export function impactFromSeverity(severity: Severity): number {
  return SEVERITY_IMPACT[severity];
}

export function criticalityFromAsset(
  type: AssetType,
  environment?: "production" | "staging" | "development",
): number {
  let base = 5;
  if (type === "contract") base = 9;
  else if (type === "web_app") base = 8;
  else if (type === "api") base = 8;
  else if (type === "infrastructure") base = 7;
  else if (type === "repository") base = 5;
  if (environment === "production") base = Math.min(10, base + 1);
  if (environment === "development") base = Math.max(1, base - 2);
  if (environment === "staging") base = Math.max(1, base - 1);
  return base;
}
