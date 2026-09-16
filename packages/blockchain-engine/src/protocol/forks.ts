import { makeFinding, sourceLoc } from "../findings.js";
import type { AnalysisContext, EngineFindingDraft, ProtocolKind } from "../types.js";

interface ForkFingerprint {
  id: string;
  protocol: ProtocolKind;
  required: string[];
  detectorNote: string;
}

const FINGERPRINTS: ForkFingerprint[] = [
  {
    id: "uniswap-v2-pair",
    protocol: "amm",
    required: ["getReserves", "swap", "skim", "token0", "token1"],
    detectorNote:
      "Uniswap V2-style pair: fee-on-transfer tokens, skim/sync donation, and K-invariant breaks are common in forks.",
  },
  {
    id: "naive-erc4626",
    protocol: "vault",
    required: ["deposit", "withdraw", "totalAssets", "convertToShares"],
    detectorNote:
      "Naive ERC-4626 fork: first-depositor inflation and donation-via-transfer are historically exploited.",
  },
  {
    id: "compound-fork",
    protocol: "lending",
    required: ["borrow", "liquidate", "accrueInterest", "exchangeRate"],
    detectorNote: "Compound-style fork: interest-rate and oracle assumptions often diverge from the original.",
  },
];

export function classifyProtocol(source: string): ProtocolKind {
  const s = source.toLowerCase();
  if (/\berc4626\b/.test(s) || /convertToShares|totalAssets/.test(source)) return "vault";
  if (/getReserves|token0|token1/.test(source) && /swap/.test(s)) return "amm";
  if (/liquidate|borrow|collateral/.test(s)) return "lending";
  if (/delegatecall/.test(s) && /upgradeTo|implementation/.test(s)) return "proxy";
  if (/bridge|lockbox|relay/.test(s)) return "bridge";
  if (/stake|reward/.test(s)) return "staking";
  if (/totalSupply|_transfer/.test(source)) return "token";
  return "unknown";
}

export function detectForks(ctx: AnalysisContext): EngineFindingDraft[] {
  const blob = ctx.files.map((f) => f.content).join("\n");
  const findings: EngineFindingDraft[] = [];
  for (const fp of FINGERPRINTS) {
    if (fp.required.every((name) => blob.includes(name))) {
      const file = ctx.files[0];
      findings.push(
        makeFinding({
          detectorId: "fork-vulnerable-pattern",
          location: sourceLoc(file?.path ?? "unknown.sol", 1, 4),
          engines: ["omnivigil-protocol"],
          evidence: { fingerprint: fp.id, protocol: fp.protocol },
          description: `Source matches forked-protocol fingerprint '${fp.id}'. ${fp.detectorNote}`,
          impact:
            "Forks often copy bugs (donation, fee-on-transfer, oracle) that audits of the original did not re-check.",
          recommendation:
            "Diff against the canonical implementation, re-run invariant tests, and treat inherited admin keys as in-scope.",
        }),
      );
    }
  }
  return findings;
}
