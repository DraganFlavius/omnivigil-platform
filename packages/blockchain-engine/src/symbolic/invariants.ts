import type { AnalysisContext, EngineFindingDraft } from "../types.js";
import { makeFinding, sourceLoc } from "../findings.js";

/** Lightweight invariant reasoning (Halmos/Mythril complement, no exploit search). */
export function checkInvariants(ctx: AnalysisContext): EngineFindingDraft[] {
  const findings: EngineFindingDraft[] = [];
  for (const contract of ctx.contracts) {
    const deposit = contract.functions.find((fn) => /deposit|mint/i.test(fn.name) && fn.kind === "function");
    const totalAssets = contract.functions.find((fn) => fn.name === "totalAssets" || fn.name === "totalSupply");
    if (
      deposit &&
      totalAssets &&
      /balanceOf\s*\(\s*address\s*\(\s*this\s*\)/.test(deposit.maskedBody + (totalAssets.maskedBody ?? ""))
    ) {
      findings.push(
        makeFinding({
          detectorId: "donation-attack",
          location: sourceLoc(contract.filePath, deposit.startLine, deposit.endLine),
          engines: ["omnivigil-symbolic"],
          functionName: deposit.name,
          evidence: { invariant: "totalAssets_uses_raw_balance", contract: contract.name },
          description: `Symbolic-lite invariant: ${contract.name} appears to define total assets from a raw token balance. The invariant 'internal accounting == token.balanceOf(this)' does not hold under donations.`,
          recommendation:
            "Assert that convertToShares is independent of unsolicited token transfers. Run Halmos/Foundry on the generated owner properties.",
        }),
      );
    }
  }
  return findings;
}
