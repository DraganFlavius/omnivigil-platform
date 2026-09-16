import { makeFinding, contractLoc } from "../findings.js";
import type { AnalysisContext, EngineFindingDraft } from "../types.js";
import { disassemble, toPseudoSource } from "./disasm.js";

export function analyzeBytecode(ctx: AnalysisContext): EngineFindingDraft[] {
  const hex = ctx.bytecode?.bytecode ?? ctx.input.bytecode ?? ctx.onChain?.bytecode;
  if (!hex || hex === "0x") return [];
  const dis = ctx.bytecode ?? disassemble(hex);
  const findings: EngineFindingDraft[] = [];
  const loc = contractLoc(ctx.input.asset.chainId, ctx.input.asset.address);
  const missingAuth = dis.hasCall && dis.callerChecks === 0;

  if (dis.hasDelegateCall || dis.hasSelfdestruct || missingAuth || dis.hasCreate2) {
    findings.push(
      makeFinding({
        detectorId: "bytecode-dangerous-ops",
        location: loc,
        engines: ["omnivigil-bytecode"],
        evidence: {
          selectors: dis.selectors.slice(0, 20),
          hasDelegateCall: dis.hasDelegateCall,
          hasSelfdestruct: dis.hasSelfdestruct,
          hasCall: dis.hasCall,
          hasCreate2: dis.hasCreate2,
          callerChecks: dis.callerChecks,
          decompiledPreview: toPseudoSource(dis).slice(0, 1500),
        },
        description: [
          "Source is missing or incomplete; analysis used EVM disassembly.",
          dis.hasDelegateCall ? "DELEGATECALL is present (proxy or injection risk)." : "",
          dis.hasSelfdestruct ? "SELFDESTRUCT is present." : "",
          missingAuth ? "CALL occurs without any CALLER opcode in the bytecode (weak authorization signal)." : "",
        ]
          .filter(Boolean)
          .join(" "),
        recommendation:
          "Obtain verified source. If this is a proxy, confirm ERC-1967 slots and admin. Treat unverified contracts with DELEGATECALL/SELFDESTRUCT as high operational risk.",
        confidence: ctx.files.length === 0 ? 64 : 55,
      }),
    );
  }
  return findings;
}

export { disassemble, toPseudoSource };
