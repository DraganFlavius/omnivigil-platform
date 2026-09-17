import { describe, expect, it } from "vitest";
import { DETECTOR_CATALOG } from "./catalog.js";

/** Frozen for finding fingerprints. Do not rename. */
const FROZEN_DETECTOR_IDS = [
  "reentrancy-cei",
  "reentrancy-cross-function",
  "reentrancy-readonly",
  "access-control-missing",
  "tx-origin-auth",
  "oracle-manipulation",
  "flash-loan-vector",
  "donation-attack",
  "precision-loss",
  "upgradeability-uninitialized",
  "proxy-storage-collision",
  "centralization-risk",
  "rug-pull-pattern",
  "delegatecall-untrusted",
  "selfdestruct-reachable",
  "unchecked-call-return",
  "timestamp-dependence",
  "bytecode-dangerous-ops",
  "onchain-privilege-surface",
  "fork-vulnerable-pattern",
  "solana-missing-signer",
  "move-unconstrained-entry",
] as const;

describe("detector catalog", () => {
  it("keeps frozen detector ids stable", () => {
    const ids = DETECTOR_CATALOG.map((d) => d.id);
    expect(ids).toEqual([...FROZEN_DETECTOR_IDS]);
  });

  it("documents limitations instead of beating commercial tools", () => {
    for (const entry of DETECTOR_CATALOG) {
      expect(entry.limitations.length).toBeGreaterThan(10);
      expect(entry).not.toHaveProperty("beyondCommercial");
    }
  });
});
