import type { FindingLocation } from "@omnivigil/core";
import type { NormalizedFinding } from "./types.js";

export function locationKey(location: FindingLocation): string {
  if (location.kind === "source") {
    return `src:${location.filePath}:${location.startLine}:${location.endLine}`;
  }
  return `ct:${location.chainId}:${location.address.toLowerCase()}:${location.functionSelector ?? ""}`;
}

export function fingerprint(finding: Pick<NormalizedFinding, "detectorId" | "location" | "assetId">): string {
  return `${finding.assetId}|${finding.detectorId}|${locationKey(finding.location)}`;
}

export function clusterKey(finding: Pick<NormalizedFinding, "cweIds" | "detectorId" | "assetId">): string {
  const cwe = [...finding.cweIds].sort()[0] ?? finding.detectorId.split("-")[0] ?? "misc";
  return `${finding.assetId}|${cwe}|${finding.detectorId.split("-")[0]}`;
}
