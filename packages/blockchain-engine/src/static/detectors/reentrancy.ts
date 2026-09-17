import { snippet } from "../../solidity/text.js";
import { makeFinding, sourceLoc } from "../../findings.js";
import type { AnalysisContext, EngineFindingDraft } from "../../types.js";
import { reachableFunctions } from "../../solidity/inheritance.js";
import {
  functionExternalCalls,
  functionStorageWrites,
  hasReentrancyGuard,
  isExternallyCallable,
  isViewLike,
  stateNames,
  viewReadsState,
} from "../helpers.js";

export function detectReentrancy(ctx: AnalysisContext): EngineFindingDraft[] {
  const findings: EngineFindingDraft[] = [];
  for (const contract of ctx.contracts) {
    if (contract.kind !== "contract") continue;
    const names = stateNames(contract);
    const reachable = reachableFunctions(contract);
    const guardedFns = new Set(
      reachable.filter((fn) => hasReentrancyGuard(fn, contract)).map((fn) => fn.name),
    );
    const ceiViolators: string[] = [];

    for (const fn of reachable) {
      if (!isExternallyCallable(fn) || isViewLike(fn)) continue;
      if (contract.parser === "solc-ast" && fn.hasUninterpretedAssembly) {
        continue;
      }
      const calls = functionExternalCalls(fn, contract).filter((c) => c.kind !== "staticcall");
      if (calls.length === 0) continue;
      const writes = functionStorageWrites(fn, contract, names);
      const firstCall = calls[0]!.index;
      const writesAfterCall = writes.filter((w) => w.index > firstCall);
      const guarded = hasReentrancyGuard(fn, contract);

      if (writesAfterCall.length > 0 && !guarded) {
        ceiViolators.push(fn.name);
        findings.push(
          makeFinding({
            detectorId: "reentrancy-cei",
            location: sourceLoc(
              fn.inheritedFrom
                ? (ctx.contracts.find((c) => c.name === fn.inheritedFrom)?.filePath ?? contract.filePath)
                : contract.filePath,
              fn.startLine,
              fn.endLine,
            ),
            functionName: fn.name,
            snippet: snippet(
              fn.inheritedFrom
                ? (ctx.contracts.find((c) => c.name === fn.inheritedFrom)?.source ?? fn.body)
                : contract.source,
              fn.startLine,
              fn.endLine,
            ),
            evidence: {
              parser: contract.parser,
              contract: contract.name,
              inheritedFrom: fn.inheritedFrom,
              writesAfterCall: writesAfterCall.map((w) => w.name),
              callKinds: calls.map((c) => c.kind),
            },
            description: `${contract.name}.${fn.name} performs an external call before updating storage (${writesAfterCall.map((w) => w.name).join(", ")}). An untrusted callee can re-enter while accounting is stale.`,
            impact:
              "An attacker-controlled callback can repeat the privileged path and drain native or token balances.",
            recommendation:
              "Apply checks-effects-interactions: update storage first, then interact. Add a ReentrancyGuard on all mutually trusted entry points. OmniVigil does not provide an exploit.",
          }),
        );
      } else if (writesAfterCall.length > 0 && guarded) {
        // Guard present — still note read-only risk if views exist.
      }

      const viewsReadSame = reachable.filter(
        (other) =>
          isViewLike(other) &&
          isExternallyCallable(other) &&
          writesAfterCall.some((w) => viewReadsState(other, w.name)),
      );
      if (writesAfterCall.length > 0 && viewsReadSame.length > 0) {
        findings.push(
          makeFinding({
            detectorId: "reentrancy-readonly",
            location: sourceLoc(contract.filePath, fn.startLine, fn.endLine),
            functionName: fn.name,
            snippet: snippet(contract.source, fn.startLine, fn.endLine),
            evidence: {
              parser: contract.parser,
              contract: contract.name,
              viewFunctions: viewsReadSame.map((v) => v.name),
            },
            description: `${contract.name}.${fn.name} leaves storage inconsistent across an external call while view functions (${viewsReadSame.map((v) => v.name).join(", ")}) expose that storage. Integrators (oracles, vaults) can be misled.`,
            impact:
              "A read-only reentrancy can manipulate reported reserves, share price, or collateral value without writing state in the victim function itself.",
            recommendation:
              "Make views revert when a reentrancy lock is taken, or keep storage consistent before any external call. Do not rely on unguarded views as oracles.",
          }),
        );
      }
    }

    const unguardedMutators = reachable.filter(
      (fn) =>
        isExternallyCallable(fn) &&
        !isViewLike(fn) &&
        !hasReentrancyGuard(fn, contract) &&
        functionStorageWrites(fn, contract, names).length > 0,
    );
    if (ceiViolators.length > 0 && unguardedMutators.some((fn) => !ceiViolators.includes(fn.name))) {
      findings.push(
        makeFinding({
          detectorId: "reentrancy-cross-function",
          location: sourceLoc(contract.filePath, contract.startLine, contract.startLine + 1),
          evidence: {
            parser: contract.parser,
            contract: contract.name,
            ceiViolators,
            unguardedMutators: unguardedMutators.map((fn) => fn.name),
            guardedFunctions: [...guardedFns],
          },
          description: `${contract.name} has a CEI violation in ${ceiViolators.join(", ")} while other state-changing functions remain unguarded. Shared storage can be re-entered through a sibling function.`,
          impact: "Cross-function reentrancy can bypass a lock that exists on only one entry point.",
          recommendation:
            "Share a single nonReentrant modifier (or equivalent lock) across every function that reads or writes the affected storage.",
        }),
      );
    }
  }
  return findings;
}
