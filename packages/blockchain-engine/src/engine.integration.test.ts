import { describe, expect, it } from "vitest";
import { BlockchainEngine, scanSoliditySource } from "./engine.js";
import { mergeFindings } from "./confidence.js";
import { parseSlitherJson } from "./adapters/external.js";
import { disassemble } from "./bytecode/disasm.js";
import { loadFixture } from "./test-utils.js";
import { sourceLoc } from "./findings.js";
import { makeFinding } from "./findings.js";

function ids(result: { findings: { detectorId: string }[] }): string[] {
  return [...new Set(result.findings.map((f) => f.detectorId))];
}

describe("custom detectors on known vulnerable contracts", () => {
  it("flags classic reentrancy (SWC-107) on VulnerableBank", async () => {
    const result = await scanSoliditySource(loadFixture("ReentrancyVulnerable.sol"), "ReentrancyVulnerable.sol");
    expect(ids(result)).toContain("reentrancy-cei");
    const finding = result.findings.find((f) => f.detectorId === "reentrancy-cei")!;
    expect(finding.swcIds).toContain("SWC-107");
    expect(finding.cweIds).toContain("CWE-841");
    expect(finding.severity).toBe("critical");
    expect(finding.evidence.ethical).toEqual({
      reportToOwnerOnly: true,
      generateExploits: false,
      executeExploits: false,
    });
    expect(finding.evidence).not.toHaveProperty("payload");
    expect(result.attackPaths.length).toBeGreaterThan(0);
  });

  it("does not flag CEI reentrancy on a guarded checks-effects-interactions bank", async () => {
    const result = await scanSoliditySource(loadFixture("ReentrancySafe.sol"), "ReentrancySafe.sol");
    expect(ids(result)).not.toContain("reentrancy-cei");
  });

  it("does not flag CEI reentrancy on OpenZeppelin-style nonReentrant even when CEI is inverted", async () => {
    const result = await scanSoliditySource(loadFixture("ReentrancyGuardOz.sol"), "ReentrancyGuardOz.sol");
    expect(ids(result)).not.toContain("reentrancy-cei");
  });

  it("does not crash on Yul/assembly withdraw", async () => {
    const result = await scanSoliditySource(loadFixture("YulAssemblyBank.sol"), "YulAssemblyBank.sol");
    const cei = result.findings.filter((f) => f.detectorId === "reentrancy-cei");
    expect(cei.every((f) => f.confidence <= 75)).toBe(true);
  });

  it("flags missing access control on mint and setOwner", async () => {
    const result = await scanSoliditySource(loadFixture("MissingAccessControl.sol"), "MissingAccessControl.sol");
    expect(ids(result)).toContain("access-control-missing");
    const mint = result.findings.find(
      (f) => f.detectorId === "access-control-missing" && f.evidence.functionName === "mint",
    );
    expect(mint).toBeDefined();
  });

  it("flags spot-oracle manipulation", async () => {
    const result = await scanSoliditySource(loadFixture("OracleSpotPrice.sol"), "OracleSpotPrice.sol");
    expect(ids(result)).toContain("oracle-manipulation");
  });

  it("flags donation/inflation accounting on a naive vault", async () => {
    const result = await scanSoliditySource(loadFixture("DonationVault.sol"), "DonationVault.sol");
    expect(ids(result)).toContain("donation-attack");
    expect(result.protocol).toBe("vault");
    expect(result.generatedProperties.some((p) => p.framework === "foundry")).toBe(true);
  });

  it("flags rug-pull admin patterns", async () => {
    const result = await scanSoliditySource(loadFixture("RugPullToken.sol"), "RugPullToken.sol");
    expect(ids(result)).toContain("rug-pull-pattern");
    expect(ids(result)).toContain("centralization-risk");
  });

  it("flags uninitialized initialize and proxy storage risks", async () => {
    const result = await scanSoliditySource(loadFixture("UninitializedProxy.sol"), "UninitializedProxy.sol");
    expect(ids(result)).toContain("upgradeability-uninitialized");
    expect(ids(result)).toContain("proxy-storage-collision");
  });

  it("flags flash-loan callbacks that read spot reserves", async () => {
    const result = await scanSoliditySource(loadFixture("FlashLoanCallback.sol"), "FlashLoanCallback.sol");
    expect(ids(result)).toContain("flash-loan-vector");
  });

  it("flags division-before-multiplication", async () => {
    const result = await scanSoliditySource(loadFixture("PrecisionLoss.sol"), "PrecisionLoss.sol");
    expect(ids(result)).toContain("precision-loss");
  });

  it("flags tx.origin authorization", async () => {
    const src = `pragma solidity ^0.8.24; contract T { address owner; function set() public { require(tx.origin == owner); owner = msg.sender; } }`;
    const result = await scanSoliditySource(src, "TxOrigin.sol");
    expect(ids(result)).toContain("tx-origin-auth");
  });
});

describe("bytecode and on-chain stages", () => {
  it("disassembles DELEGATECALL/SELFDESTRUCT and reports bytecode-dangerous-ops", async () => {
    const dis = disassemble("0xf4ff");
    expect(dis.hasDelegateCall).toBe(true);
    expect(dis.hasSelfdestruct).toBe(true);
    const engine = new BlockchainEngine({ skipExternalTools: true });
    const result = await engine.scan({
      asset: {
        name: "unverified",
        chainId: 1,
        address: "0x00000000000000000000000000000000000000aa",
        vm: "evm",
      },
      bytecode: "0xf4ff",
    });
    expect(ids(result)).toContain("bytecode-dangerous-ops");
    expect(result.language).toBe("bytecode");
  });

  it("reports live privilege surface from an on-chain snapshot", async () => {
    const engine = new BlockchainEngine({ skipExternalTools: true });
    const result = await engine.scan({
      asset: {
        name: "token",
        chainId: 56,
        address: "0x00000000000000000000000000000000000000bb",
        vm: "evm",
      },
      bytecode: "0x00",
      onChain: {
        owner: "0x00000000000000000000000000000000000000cc",
        ownerIsContract: false,
        hasMint: true,
        hasBlacklist: true,
        lpLocked: false,
        topHolderPercent: 62,
        taxBps: 2500,
        recentTxAnomalies: ["ownership transferred in last 24h"],
      },
    });
    expect(ids(result)).toContain("onchain-privilege-surface");
    expect(result.metadata.chainName).toBe("BNB Smart Chain");
  });
});

describe("multi-chain skeletons", () => {
  it("flags Anchor accounts missing Signer", async () => {
    const engine = new BlockchainEngine({ skipExternalTools: true });
    const result = await engine.scan({
      asset: {
        name: "anchor-vault",
        chainId: 101,
        address: "So11111111111111111111111111111111111111112",
        vm: "solana",
      },
      sources: [{ path: "src/lib.rs", content: loadFixture("anchor_vault.rs") }],
    });
    expect(ids(result)).toContain("solana-missing-signer");
  });

  it("flags Move public entry without signer", async () => {
    const engine = new BlockchainEngine({ skipExternalTools: true });
    const result = await engine.scan({
      asset: {
        name: "sui-bank",
        chainId: 784,
        address: "0x1",
        vm: "sui",
      },
      sources: [{ path: "bank.move", content: loadFixture("bank.move") }],
    });
    expect(ids(result)).toContain("move-unconstrained-entry");
  });
});

describe("confidence and external adapters", () => {
  it("increases confidence when independent engines agree", () => {
    const loc = sourceLoc("A.sol", 10, 20);
    const a = makeFinding({
      detectorId: "reentrancy-cei",
      location: loc,
      engines: ["omnivigil-static"],
      confidence: 80,
    });
    expect(a.confidence).toBeLessThanOrEqual(75);
    const b = makeFinding({
      detectorId: "reentrancy-cei",
      location: loc,
      engines: ["slither"],
      confidence: 70,
    });
    const merged = mergeFindings([[a], [b]]);
    expect(merged).toHaveLength(1);
    expect(merged[0]!.engines).toEqual(expect.arrayContaining(["omnivigil-static", "slither"]));
    expect(merged[0]!.confidence).toBeGreaterThan(a.confidence);
    expect(merged[0]!.evidence.agreement).toBe(2);
  });

  it("maps Slither JSON into standardized findings", () => {
    const json = JSON.stringify({
      results: {
        detectors: [
          {
            check: "reentrancy-eth",
            impact: "High",
            confidence: "High",
            description: "Reentrancy in withdraw",
            elements: [{ source_mapping: { filename_relative: "Bank.sol", lines: [12] } }],
          },
        ],
      },
    });
    const findings = parseSlitherJson(json, {
      asset: {
        name: "x",
        chainId: 1,
        address: "0x0000000000000000000000000000000000000001",
        vm: "evm",
      },
      sources: [{ path: "Bank.sol", content: "" }],
    });
    expect(findings[0]?.detectorId).toBe("reentrancy-cei");
    expect(findings[0]?.engines).toContain("slither");
  });
});

describe("ethics", () => {
  it("never includes exploit payloads on any finding", async () => {
    const result = await scanSoliditySource(loadFixture("ReentrancyVulnerable.sol"), "ReentrancyVulnerable.sol");
    for (const finding of result.findings) {
      expect(JSON.stringify(finding.evidence)).not.toMatch(/exploit payload|craft calldata/i);
      expect(finding.recommendation).not.toMatch(/run this attack/i);
    }
    expect(result.metadata.ethicalConstraints.generateExploits).toBe(false);
  });
});

describe("pipeline failure modes", () => {
  it("rejects a scan with no sources, bytecode, or on-chain data", async () => {
    const engine = new BlockchainEngine({ skipExternalTools: true });
    await expect(
      engine.scan({
        asset: {
          name: "empty",
          chainId: 1,
          address: "0x0000000000000000000000000000000000000001",
          vm: "evm",
        },
      }),
    ).rejects.toThrow(/requires sources/);
  });
});
