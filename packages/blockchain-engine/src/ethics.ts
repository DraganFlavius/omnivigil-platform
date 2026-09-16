import { ETHICAL_CONSTRAINTS } from "@omnivigil/core";
import type { EngineFindingDraft } from "./types.js";

const FORBIDDEN_EVIDENCE_KEYS = new Set([
  "payload",
  "exploit",
  "poc",
  "proofOfConcept",
  "calldata",
  "exploitCode",
  "attackTx",
]);

const FORBIDDEN_TEXT =
  /\b(exploit payload|craft calldata|run this attack|selfdestruct\(payable)\b/i;

export function ethicalConstraints() {
  return { ...ETHICAL_CONSTRAINTS } as const;
}

export function assertEthicalFinding(finding: EngineFindingDraft): EngineFindingDraft {
  for (const key of Object.keys(finding.evidence)) {
    if (FORBIDDEN_EVIDENCE_KEYS.has(key)) {
      const { [key]: _dropped, ...rest } = finding.evidence;
      finding = { ...finding, evidence: rest };
    }
  }
  if (FORBIDDEN_TEXT.test(finding.recommendation) || FORBIDDEN_TEXT.test(finding.description)) {
    finding = {
      ...finding,
      description: finding.description.replace(FORBIDDEN_TEXT, "[redacted]"),
      recommendation:
        "Apply checks-effects-interactions, restrict privileged functions, and add invariant tests. OmniVigil does not provide exploit code.",
    };
  }
  finding.evidence = {
    ...finding.evidence,
    ethical: {
      reportToOwnerOnly: true,
      generateExploits: false,
      executeExploits: false,
    },
  };
  return finding;
}

export function sanitizeResultFindings(findings: EngineFindingDraft[]): EngineFindingDraft[] {
  return findings.map(assertEthicalFinding);
}
