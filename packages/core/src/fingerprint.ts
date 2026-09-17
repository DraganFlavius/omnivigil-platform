import { createHash } from "node:crypto";
import { checksumAddress, isEvmAddress } from "./evm-address.js";
import type { FindingLocation } from "./models/finding.js";

export const DETECTOR_VERSION = "1";

export function contractAssetStableKey(chainId: number, address: string): string {
  const canonical = isEvmAddress(address) ? checksumAddress(address) : address.trim();
  return `${chainId}:${canonical}`;
}

export function sourceAssetStableKey(assetId: string): string {
  return assetId;
}

export function normalizeFindingLocation(
  location: FindingLocation,
  selector?: string | null,
): string {
  if (location.kind === "source") {
    const file = location.filePath.replace(/\\/g, "/").toLowerCase();
    return `${file}:${location.startLine}-${location.endLine}`;
  }
  const sel = selector ?? location.functionSelector ?? "";
  return `selector:${sel}`;
}

export function findingFingerprint(input: {
  detectorId: string;
  chainId?: number | null;
  assetStableKey: string;
  normalizedLocation: string;
}): string {
  const chainIdOrDash = input.chainId == null ? "-" : String(input.chainId);
  const material = `${input.detectorId}|${chainIdOrDash}|${input.assetStableKey}|${input.normalizedLocation}`;
  return createHash("sha256").update(material).digest("hex");
}

export function fingerprintFromFindingParts(input: {
  detectorId: string;
  location: FindingLocation;
  assetId: string;
  chainId?: number | null;
  address?: string | null;
  selector?: string | null;
}): string {
  const chainId =
    input.chainId ?? (input.location.kind === "contract" ? input.location.chainId : null);
  const assetStableKey =
    chainId != null && input.address
      ? contractAssetStableKey(chainId, input.address)
      : input.location.kind === "contract"
        ? contractAssetStableKey(input.location.chainId, input.location.address)
        : sourceAssetStableKey(input.assetId);
  return findingFingerprint({
    detectorId: input.detectorId,
    chainId,
    assetStableKey,
    normalizedLocation: normalizeFindingLocation(input.location, input.selector),
  });
}
