import type { FindingLocation } from "@omnivigil/core";
import type { RawFinding } from "./types.js";

export function locationKey(location: FindingLocation): string {
  if (location.kind === "source") {
    return `src:${location.filePath}:${location.startLine}:${location.endLine}`;
  }
  return `ct:${location.chainId}:${location.address.toLowerCase()}:${location.functionSelector ?? ""}`;
}

export function findingKey(finding: Pick<RawFinding, "detectorId" | "location" | "assetId">): string {
  return `${finding.assetId}|${finding.detectorId}|${locationKey(finding.location)}`;
}

export function clusterKeyFor(finding: Pick<RawFinding, "cweIds" | "detectorId" | "assetId">): string {
  const cwe = [...finding.cweIds].sort()[0] ?? finding.detectorId.split("-")[0] ?? "misc";
  const family = finding.detectorId.split("-")[0] ?? "misc";
  return `${finding.assetId}|${cwe}|${family}`;
}

export function fileContext(location: FindingLocation): string {
  return location.kind === "source" ? location.filePath : `${location.chainId}:${location.address}`;
}

export function isFixturePath(location: FindingLocation): boolean {
  if (location.kind !== "source") return false;
  return /(^|\/)(fixtures?|tests?|__tests__|spec)s?(\/|$)/i.test(location.filePath) || /\.(test|spec)\.[cm]?[jt]sx?$/i.test(location.filePath);
}

export function detectorFamily(detectorId: string): string {
  return detectorId.split("-")[0] ?? detectorId;
}

export function confidenceToScore(confidence: number): number {
  return Math.max(0, Math.min(1, confidence / 100));
}

export function scoreToConfidence(score: number): number {
  return Math.max(0, Math.min(100, Math.round(score * 100)));
}

export function sanitizePatch(patch: string | null): string | null {
  if (!patch) return null;
  if (/(exploit payload|proof.of.concept attack|weaponi[sz]e)/i.test(patch)) return null;
  return patch.slice(0, 20_000);
}

export function looksLikeUnifiedDiff(patch: string): boolean {
  return /^---\s/m.test(patch) && /^\+\+\+\s/m.test(patch);
}

export function withKeys(findings: RawFinding[]): Array<RawFinding & { key: string }> {
  return findings.map((finding) => ({ ...finding, key: finding.key ?? findingKey(finding) }));
}
