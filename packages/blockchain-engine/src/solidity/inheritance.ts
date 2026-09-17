import type { ParsedContract, ParsedFunction, ResolvedModifier } from "./ir.js";

const REENTRANT_NAME = /nonreentrant|noreentr|reentrancyguard|^lock$/i;
const AUTH_NAME =
  /^(onlyOwner|onlyRole|onlyAdmin|onlyMinter|onlyGovernance|onlyGovernor|onlyGuardian|onlyOperator|onlyController|onlyVault|onlyKeeper|onlyOwnerOrAdmin|restricted|auth|authorised|authorized|requiresAuth)$/i;
const INITIALIZER_NAME = /^(initializer|reinitializer|onlyInitializing)$/i;

export function modifierHasNonReentrantSemantics(name: string, args: string[] = []): boolean {
  void args;
  return REENTRANT_NAME.test(name);
}

export function modifierHasAuthSemanticsByName(name: string): boolean {
  return AUTH_NAME.test(name);
}

export function modifierHasInitializerSemanticsByName(name: string): boolean {
  return INITIALIZER_NAME.test(name);
}

export function resolveModifiers(names: string[]): ResolvedModifier[] {
  return names.map((name) => ({
    name,
    args: [],
    hasNonReentrantSemantics: modifierHasNonReentrantSemantics(name),
    hasAuthSemantics: modifierHasAuthSemanticsByName(name),
    hasInitializerSemantics: modifierHasInitializerSemanticsByName(name),
  }));
}

export function emptyCallWriteFacts(fn: Omit<ParsedFunction, "externalCalls" | "storageWrites" | "modifiersResolved"> & {
  modifiersResolved?: ResolvedModifier[];
  externalCalls?: ParsedFunction["externalCalls"];
  storageWrites?: ParsedFunction["storageWrites"];
}): ParsedFunction {
  return {
    ...fn,
    externalCalls: fn.externalCalls ?? [],
    storageWrites: fn.storageWrites ?? [],
    modifiersResolved: fn.modifiersResolved ?? resolveModifiers(fn.modifiers),
  };
}

/**
 * Copy public/external/internal (non-private) parent functions onto children
 * that do not override them. Used after regex or AST parse.
 */
export function attachInheritedFunctions(contracts: ParsedContract[]): ParsedContract[] {
  const byName = new Map(contracts.map((c) => [c.name, c]));
  return contracts.map((contract) => {
    const bases =
      contract.linearizedBases.length > 0
        ? contract.linearizedBases.filter((n) => n !== contract.name)
        : contract.inheritance;
    const inheritedFunctions: ParsedFunction[] = [];
    const stateVariables = [...contract.stateVariables];
    const seenFn = new Set(
      contract.functions.filter((fn) => fn.kind !== "modifier").map((fn) => fn.name),
    );
    const seenState = new Set(stateVariables.map((s) => s.name));
    for (const baseName of bases) {
      const base = byName.get(baseName);
      if (!base) continue;
      for (const fn of base.functions) {
        if (fn.kind === "constructor" || fn.kind === "modifier") continue;
        if (fn.visibility === "private") continue;
        if (seenFn.has(fn.name)) continue;
        seenFn.add(fn.name);
        inheritedFunctions.push({ ...fn, inheritedFrom: base.name });
      }
      for (const sv of base.stateVariables) {
        if (seenState.has(sv.name)) continue;
        seenState.add(sv.name);
        stateVariables.push(sv);
      }
    }
    const linearizedBases =
      contract.linearizedBases.length > 0 ? contract.linearizedBases : [contract.name, ...bases];
    const usesReentrancyGuard =
      contract.usesReentrancyGuard ||
      linearizedBases.some((n) => /reentrancyguard/i.test(n)) ||
      inheritedFunctions.some((fn) => fn.modifiersResolved.some((m) => m.hasNonReentrantSemantics));
    return {
      ...contract,
      linearizedBases,
      inheritedFunctions,
      stateVariables,
      usesReentrancyGuard,
    };
  });
}

export function reachableFunctions(contract: ParsedContract): ParsedFunction[] {
  const own = contract.functions.filter((fn) => fn.kind !== "modifier");
  const ownNames = new Set(own.map((fn) => fn.name));
  const inherited = contract.inheritedFunctions.filter((fn) => !ownNames.has(fn.name));
  return [...own, ...inherited];
}
