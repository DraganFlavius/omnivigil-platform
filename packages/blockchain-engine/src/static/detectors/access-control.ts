import { snippet } from "../../solidity/text.js";
import { reachableFunctions } from "../../solidity/inheritance.js";
import { makeFinding, sourceLoc } from "../../findings.js";
import type { AnalysisContext, EngineFindingDraft } from "../../types.js";
import {
  findExternalCalls,
  functionLooksAccessPrivileged,
  hasAuth,
  isExternallyCallable,
  isUntrustedDelegateTarget,
  isViewLike,
  usesTxOriginAuthorization,
} from "../helpers.js";

export function detectAccessControl(ctx: AnalysisContext): EngineFindingDraft[] {
  const findings: EngineFindingDraft[] = [];
  for (const contract of ctx.contracts) {
    if (contract.kind !== "contract") continue;
    const privileged: string[] = [];
    for (const fn of reachableFunctions(contract)) {
      if (!isExternallyCallable(fn) || isViewLike(fn)) continue;
      if (fn.kind === "constructor") continue;

      if (usesTxOriginAuthorization(fn, contract)) {
        findings.push(
          makeFinding({
            detectorId: "tx-origin-auth",
            location: sourceLoc(contract.filePath, fn.startLine, fn.endLine),
            functionName: fn.name,
            snippet: snippet(contract.source, fn.startLine, fn.endLine),
            evidence: { contract: contract.name, parser: contract.parser },
            description: `${contract.name}.${fn.name} uses tx.origin in a control-flow condition. A phishing contract can inherit the victim's origin.`,
            recommendation: "Authorize with msg.sender (or a role/capability), never tx.origin.",
          }),
        );
      }

      const astDelegate = contract.parser === "solc-ast"
        ? fn.externalCalls.filter((c) => isUntrustedDelegateTarget(fn, contract, c))
        : [];
      const regexDelegate =
        contract.parser !== "solc-ast" &&
        findExternalCalls(fn.maskedBody).some((c) => c.kind === "delegatecall") &&
        !hasAuth(fn, contract);

      if (astDelegate.length > 0 || regexDelegate) {
        findings.push(
          makeFinding({
            detectorId: "delegatecall-untrusted",
            location: sourceLoc(contract.filePath, fn.startLine, fn.endLine),
            functionName: fn.name,
            snippet: snippet(contract.source, fn.startLine, fn.endLine),
            evidence: { contract: contract.name, parser: contract.parser },
            description: `${contract.name}.${fn.name} performs delegatecall without a trusted target. User-controlled or writable targets execute in this contract's storage context.`,
            recommendation:
              "Hard-code trusted implementations, authorize upgrades, and follow ERC-1967. Never delegatecall to caller-supplied addresses.",
          }),
        );
      }

      const privilegedFn = functionLooksAccessPrivileged(fn);
      if (!privilegedFn) continue;
      if (hasAuth(fn, contract)) {
        privileged.push(fn.name);
        continue;
      }
      findings.push(
        makeFinding({
          detectorId: "access-control-missing",
          location: sourceLoc(contract.filePath, fn.startLine, fn.endLine),
          functionName: fn.name,
          snippet: snippet(contract.source, fn.startLine, fn.endLine),
          evidence: {
            contract: contract.name,
            parser: contract.parser,
            sinks: fn.externalCalls.map((c) => c.kind),
          },
          description: `${contract.name}.${fn.name} is ${fn.visibility} and performs a privileged action (mint, upgrade, ownership, funds, or selfdestruct) without an authorization modifier or msg.sender check.`,
          impact:
            "Any caller can seize the privileged path: mint, drain, upgrade, or take ownership, depending on the function body.",
          recommendation:
            "Restrict the function with onlyOwner/onlyRole (or equivalent), and move the role behind a timelock or multisig for production.",
        }),
      );
      privileged.push(fn.name);

      if (/\bselfdestruct\s*\(|\bsuicide\s*\(/.test(fn.maskedBody) && !hasAuth(fn, contract)) {
        findings.push(
          makeFinding({
            detectorId: "selfdestruct-reachable",
            location: sourceLoc(contract.filePath, fn.startLine, fn.endLine),
            functionName: fn.name,
            snippet: snippet(contract.source, fn.startLine, fn.endLine),
            evidence: { contract: contract.name, parser: contract.parser },
          }),
        );
      }
    }

    const authFns = reachableFunctions(contract).filter(
      (fn) => isExternallyCallable(fn) && !isViewLike(fn) && hasAuth(fn, contract),
    );
    if (authFns.length >= 3) {
      findings.push(
        makeFinding({
          detectorId: "centralization-risk",
          location: sourceLoc(contract.filePath, contract.startLine, contract.startLine + 2),
          evidence: {
            contract: contract.name,
            parser: contract.parser,
            privilegedFunctions: authFns.map((fn) => fn.name),
          },
          severity: authFns.some((fn) =>
            /mint|upgrade|blacklist|setFee|pause/i.test(fn.name),
          )
            ? "high"
            : "medium",
          description: `${contract.name} concentrates ${authFns.length} privileged entry points on a single owner/role pattern, including ${authFns.map((fn) => fn.name).slice(0, 8).join(", ")}.`,
          impact:
            "Compromise or malice of the privileged key can pause markets, mint supply, blacklist holders, or upgrade logic.",
          recommendation:
            "Split roles, require a timelock plus multisig, and publish the privileged surface in the owner report. This is a control-risk finding, not an exploit.",
        }),
      );
    }
  }
  return findings;
}
