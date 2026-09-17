import { describe, expect, it } from "vitest";
import { checksumAddress } from "./evm-address.js";
import {
  contractAssetStableKey,
  findingFingerprint,
  fingerprintFromFindingParts,
  normalizeFindingLocation,
} from "./fingerprint.js";

describe("findingFingerprint", () => {
  const base = {
    detectorId: "reentrancy-cei",
    chainId: 1,
    assetStableKey: contractAssetStableKey(1, "0x00000000000000000000000000000000000000aA"),
    normalizedLocation: "contracts/vault.sol:40-52",
  };

  it("is stable for the same input", () => {
    expect(findingFingerprint(base)).toBe(findingFingerprint(base));
    expect(findingFingerprint(base)).toMatch(/^[a-f0-9]{64}$/);
  });

  it("changes when only the source line range changes", () => {
    const shifted = findingFingerprint({
      ...base,
      normalizedLocation: "contracts/vault.sol:41-52",
    });
    expect(shifted).not.toBe(findingFingerprint(base));
  });

  it("treats mixed-case EVM addresses as the same contract key", () => {
    expect(contractAssetStableKey(1, "0x00000000000000000000000000000000000000AA")).toBe(
      contractAssetStableKey(1, "0x00000000000000000000000000000000000000aa"),
    );
  });
});

describe("normalizeFindingLocation", () => {
  it("posix-lowercases Windows paths", () => {
    expect(
      normalizeFindingLocation({
        kind: "source",
        filePath: "Contracts\\Vault.sol",
        startLine: 10,
        endLine: 12,
      }),
    ).toBe("contracts/vault.sol:10-12");
  });

  it("uses selector: form for contract locations", () => {
    expect(
      normalizeFindingLocation({
        kind: "contract",
        chainId: 1,
        address: "0x0000000000000000000000000000000000000001",
        functionSelector: "0x3ccfd60b",
      }),
    ).toBe("selector:0x3ccfd60b");
  });
});

describe("fingerprintFromFindingParts", () => {
  it("matches across two scans of the same bug", () => {
    const loc = {
      kind: "source" as const,
      filePath: "Vault.sol",
      startLine: 20,
      endLine: 30,
    };
    const a = fingerprintFromFindingParts({
      detectorId: "reentrancy-cei",
      location: loc,
      assetId: "44444444-4444-4444-8444-444444444444",
      chainId: 1,
      address: checksumAddress("0x0000000000000000000000000000000000000001"),
    });
    const b = fingerprintFromFindingParts({
      detectorId: "reentrancy-cei",
      location: loc,
      assetId: "44444444-4444-4444-8444-444444444444",
      chainId: 1,
      address: "0x0000000000000000000000000000000000000001",
    });
    expect(a).toBe(b);
  });
});
