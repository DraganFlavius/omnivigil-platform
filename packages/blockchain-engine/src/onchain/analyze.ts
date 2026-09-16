import { makeFinding, contractLoc } from "../findings.js";
import type { AnalysisContext, EngineFindingDraft } from "../types.js";

export function analyzeOnChain(ctx: AnalysisContext): EngineFindingDraft[] {
  const snap = ctx.onChain;
  if (!snap) return [];
  const findings: EngineFindingDraft[] = [];
  const loc = contractLoc(ctx.input.asset.chainId, ctx.input.asset.address);
  const flags: string[] = [];
  if (snap.owner && snap.ownerIsContract === false) flags.push("owner is an EOA");
  if (snap.paused === true) flags.push("contract is paused");
  if (snap.hasMint) flags.push("mint selector present in bytecode");
  if (snap.hasBlacklist) flags.push("blacklist selector present");
  if (snap.taxBps !== undefined && snap.taxBps !== null && snap.taxBps > 1000) {
    flags.push(`tax ${snap.taxBps} bps`);
  }
  if (snap.lpLocked === false) flags.push("liquidity is not locked");
  if (snap.topHolderPercent !== undefined && snap.topHolderPercent !== null && snap.topHolderPercent >= 30) {
    flags.push(`top holder owns ${snap.topHolderPercent}%`);
  }
  if (snap.recentTxAnomalies?.length) flags.push(...snap.recentTxAnomalies);

  if (flags.length === 0) return findings;

  findings.push(
    makeFinding({
      detectorId: "onchain-privilege-surface",
      location: loc,
      engines: ["omnivigil-onchain"],
      severity: snap.hasMint || snap.lpLocked === false || (snap.topHolderPercent ?? 0) >= 50 ? "high" : "medium",
      description: `On-chain inspection of ${ctx.input.asset.address}: ${flags.join("; ")}.`,
      impact:
        "Live admin keys, unlocked LP, pause, mint, tax, or concentrated holders can freeze users or extract value without a source-level bug.",
      recommendation:
        "Move ownership to a timelocked multisig, lock LP, publish mint/pause/blacklist policy, and monitor anomalous admin transactions. This finding is observational, not an exploit.",
      evidence: {
        snapshot: {
          owner: snap.owner,
          ownerIsContract: snap.ownerIsContract,
          paused: snap.paused,
          hasMint: snap.hasMint,
          hasBlacklist: snap.hasBlacklist,
          taxBps: snap.taxBps,
          lpLocked: snap.lpLocked,
          topHolderPercent: snap.topHolderPercent,
          recentTxAnomalies: snap.recentTxAnomalies,
        },
      },
    }),
  );
  return findings;
}
