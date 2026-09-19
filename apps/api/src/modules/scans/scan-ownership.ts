import { AppError } from "@omnivigil/core";

export function assertAssetOwnershipForScan(
  asset: { ownershipStatus: string },
  allowUnverified: boolean,
): void {
  if (asset.ownershipStatus === "verified") return;
  if (allowUnverified) return;
  throw new AppError("forbidden", "asset ownership is not verified", {
    scanErrorCode: "scan_ownership",
  });
}
