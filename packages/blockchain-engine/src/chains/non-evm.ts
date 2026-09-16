import { makeFinding, sourceLoc } from "../findings.js";
import type { AnalysisContext, EngineFindingDraft } from "../types.js";

export function detectSolana(ctx: AnalysisContext): EngineFindingDraft[] {
  if (ctx.input.asset.vm !== "solana" && ctx.language !== "rust") return [];
  const findings: EngineFindingDraft[] = [];
  for (const file of ctx.files) {
    if (!file.path.endsWith(".rs") && ctx.language !== "rust") continue;
    const lines = file.content.split(/\r?\n/);
    lines.forEach((line, idx) => {
      const lineNo = idx + 1;
      if (/#\[derive\s*\(Accounts\)\]/.test(line) || /pub struct \w+/.test(line)) {
        // handled at struct grain below
      }
    });
    const structs = file.content.split(/#\[derive\s*\(\s*Accounts\s*\)\]/);
    for (let i = 1; i < structs.length; i += 1) {
      const body = structs[i] ?? "";
      const name = body.match(/pub struct\s+(\w+)/)?.[1] ?? "Accounts";
      const hasSigner = /\bSigner\s*</.test(body);
      const hasConstraint = /has_one|constraint\s*=/.test(body);
      if (!hasSigner || !hasConstraint) {
        const line = Math.max(1, file.content.slice(0, file.content.indexOf(body)).split(/\n/).length);
        findings.push(
          makeFinding({
            detectorId: "solana-missing-signer",
            location: sourceLoc(file.path, line, line + 8),
            engines: ["omnivigil-static"],
            evidence: { accountsStruct: name, hasSigner, hasConstraint, skeleton: true },
            description: `Anchor accounts struct ${name} in ${file.path} ${!hasSigner ? "has no Signer<>" : "lacks has_one/constraint"}. This is a Solana skeleton detector and should be confirmed with Anchor/cargo-audit tooling.`,
            recommendation:
              "Require Signer on the authority account and bind vault/mint accounts with has_one and constraint checks. Do not ship unverified account metas.",
          }),
        );
      }
    }
    if (/pub fn\s+\w+/.test(file.content) && !/Signer/.test(file.content) && ctx.files.length > 0) {
      findings.push(
        makeFinding({
          detectorId: "solana-missing-signer",
          location: sourceLoc(file.path, 1, 3),
          engines: ["omnivigil-static"],
          confidence: 55,
          evidence: { skeleton: true, note: "no Signer type in translation unit" },
          description: `${file.path} exposes pub fn handlers without a Signer type in the crate. Skeleton Solana analysis only.`,
        }),
      );
    }
  }
  return findings;
}

export function detectMove(ctx: AnalysisContext): EngineFindingDraft[] {
  if (ctx.input.asset.vm !== "sui" && ctx.input.asset.vm !== "aptos" && ctx.language !== "move") {
    return [];
  }
  const findings: EngineFindingDraft[] = [];
  for (const file of ctx.files) {
    if (!file.path.endsWith(".move") && ctx.language !== "move") continue;
    const lines = file.content.split(/\r?\n/);
    lines.forEach((line, idx) => {
      if (!/\bpublic\s+entry\s+fun\b/.test(line) && !/\bentry\s+public\s+fun\b/.test(line)) return;
      const window = lines.slice(idx, idx + 12).join("\n");
      if (!/\bsigner\b/.test(window) && !/\bTxContext\b/.test(window) && !/\b&signer\b/.test(window)) {
        findings.push(
          makeFinding({
            detectorId: "move-unconstrained-entry",
            location: sourceLoc(file.path, idx + 1, idx + 1),
            engines: ["omnivigil-static"],
            evidence: { skeleton: true, line: line.trim() },
            description: `Move entry function at ${file.path}:${idx + 1} does not obviously require a signer or capability. Skeleton Sui/Aptos analysis — confirm with Move Prover.`,
            recommendation:
              "Require &signer (Aptos) or a capability object (Sui) and abort on unauthorized addresses. Add Move Prover specs.",
          }),
        );
      }
    });
  }
  return findings;
}
