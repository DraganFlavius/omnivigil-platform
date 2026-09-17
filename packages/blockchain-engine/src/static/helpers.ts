import type { ParsedContract, ParsedFunction } from "../solidity/ir.js";

export const AUTH_MODIFIERS = new Set([
  "onlyOwner",
  "onlyRole",
  "onlyAdmin",
  "onlyMinter",
  "onlyGovernance",
  "onlyGovernor",
  "onlyGuardian",
  "onlyOperator",
  "onlyController",
  "onlyVault",
  "onlyKeeper",
  "onlyOwnerOrAdmin",
  "restricted",
  "auth",
  "authorised",
  "authorized",
  "requiresAuth",
  "onlyInitializing",
  "initializer",
  "reinitializer",
]);

export const REENTRANCY_MODIFIERS = new Set([
  "nonReentrant",
  "noReentrant",
  "noReentry",
  "reentrancyGuard",
  "lock",
  "nonreentrant",
]);

export const PRIVILEGED_NAMES = new Set([
  "setOwner",
  "transferOwnership",
  "renounceOwnership",
  "mint",
  "burn",
  "pause",
  "unpause",
  "upgradeTo",
  "upgradeToAndCall",
  "setFee",
  "setTaxFee",
  "setTax",
  "setPair",
  "includeInFee",
  "excludeFromFee",
  "blacklist",
  "setBlacklist",
  "addToBlacklist",
  "setBlacklisted",
  "setImplementation",
  "changeProxyAdmin",
  "emergencyWithdraw",
  "sweep",
  "rescue",
  "setOracle",
  "setCollateralFactor",
  "setLiquidationBonus",
  "enableTrading",
  "setTradingEnabled",
  "setMaxTx",
  "setMaxWallet",
  "initialize",
  "kill",
  "destroy",
  "selfDestruct",
]);

const CALL_RE =
  /\.(?:call|delegatecall|staticcall)\s*(?:\{[^}]*\})?\s*\(|\.(?:transfer|send)\s*\(|Address\.(?:sendValue|functionCall|functionCallWithValue)\s*\(/g;

const STORAGE_WRITE_RE =
  /\b([A-Za-z_$][\w$]*)(?:\s*\[[^\]]+\])?\s*(?:=|\+=|-=|\*=|\/=)/g;

export function isExternallyCallable(fn: ParsedFunction): boolean {
  if (fn.kind === "constructor" || fn.kind === "modifier") return false;
  if (fn.kind === "fallback" || fn.kind === "receive") return true;
  return fn.visibility === "public" || fn.visibility === "external" || fn.visibility === "default";
}

export function isViewLike(fn: ParsedFunction): boolean {
  return fn.mutability === "view" || fn.mutability === "pure";
}

export function hasAuth(fn: ParsedFunction): boolean {
  if (fn.modifiers.some((m) => AUTH_MODIFIERS.has(m))) return true;
  const body = fn.maskedBody;
  if (/\brequire\s*\(\s*msg\.sender\s*==/.test(body)) return true;
  if (/\bif\s*\(\s*msg\.sender\s*!=/.test(body)) return true;
  if (/\bonlyOwner\b/.test(body)) return true;
  if (/\b_checkRole\s*\(/.test(body)) return true;
  if (/\bhasRole\s*\([^)]+\)\s*\)/.test(body) && /\brequire\s*\(/.test(body)) return true;
  if (/\bOwnable2Step\b/.test(body)) return true;
  return false;
}

export function hasReentrancyGuard(fn: ParsedFunction, contract: ParsedContract): boolean {
  if (fn.modifiersResolved.some((m) => m.hasNonReentrantSemantics)) return true;
  if (contract.parser === "solc-ast") return false;
  if (fn.modifiers.some((m) => REENTRANCY_MODIFIERS.has(m))) return true;
  if (contract.usesReentrancyGuard && fn.modifiers.some((m) => /reentr/i.test(m))) return true;
  if (/\b_status\b/.test(fn.maskedBody) && /\b_NOT_ENTERED\b/.test(contract.source)) return true;
  return false;
}

export function viewReadsState(fn: ParsedFunction, writeName: string): boolean {
  const escaped = writeName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`\\b${escaped}\\b`).test(fn.maskedBody) || new RegExp(`\\b${escaped}\\b`).test(fn.body);
}

export interface CallHit {
  index: number;
  text: string;
  kind: "call" | "delegatecall" | "staticcall" | "transfer" | "send" | "addressLib";
}

export function findExternalCalls(maskedBody: string): CallHit[] {
  const hits: CallHit[] = [];
  CALL_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = CALL_RE.exec(maskedBody)) !== null) {
    const text = match[0];
    let kind: CallHit["kind"] = "call";
    if (text.includes("delegatecall")) kind = "delegatecall";
    else if (text.includes("staticcall")) kind = "staticcall";
    else if (text.includes(".transfer")) kind = "transfer";
    else if (text.includes(".send")) kind = "send";
    else if (text.startsWith("Address.")) kind = "addressLib";
    hits.push({ index: match.index, text, kind });
  }
  return hits;
}

export interface WriteHit {
  index: number;
  name: string;
}

export function functionExternalCalls(fn: ParsedFunction, contract: ParsedContract): CallHit[] {
  if (contract.parser === "solc-ast") {
    return fn.externalCalls.map((call) => ({
      index: call.srcStart,
      text: call.name ?? call.kind,
      kind:
        call.kind === "delegatecall"
          ? "delegatecall"
          : call.kind === "staticcall"
            ? "staticcall"
            : "call",
    }));
  }
  return findExternalCalls(fn.maskedBody);
}

export function functionStorageWrites(
  fn: ParsedFunction,
  contract: ParsedContract,
  names: Set<string>,
): WriteHit[] {
  if (contract.parser === "solc-ast") {
    return fn.storageWrites.map((write) => ({ index: write.srcStart, name: write.name }));
  }
  return findStorageWrites(fn.maskedBody, names);
}

export function findStorageWrites(maskedBody: string, stateNames: Set<string>): WriteHit[] {
  const hits: WriteHit[] = [];
  STORAGE_WRITE_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = STORAGE_WRITE_RE.exec(maskedBody)) !== null) {
    const name = match[1]!;
    if (!stateNames.has(name) && !/^(balances|_balances|shares|_shares|totalSupply|_totalSupply|owner|_owner|allowed|allowance|_allowances)$/.test(name)) {
      continue;
    }
    if (["if", "for", "while", "return", "require", "assert"].includes(name)) continue;
    hits.push({ index: match.index, name });
  }
  return hits;
}

export function stateNames(contract: ParsedContract): Set<string> {
  const names = new Set(contract.stateVariables.map((s) => s.name));
  names.add("balances");
  names.add("_balances");
  names.add("shares");
  names.add("totalSupply");
  names.add("_totalSupply");
  names.add("owner");
  names.add("_owner");
  return names;
}

export function functionLooksPrivileged(fn: ParsedFunction): boolean {
  if (PRIVILEGED_NAMES.has(fn.name)) return true;
  if (/\bselfdestruct\s*\(|\bsuicide\s*\(/.test(fn.maskedBody)) return true;
  if (/\.delegatecall\s*/.test(fn.maskedBody) || /\bdelegatecall\s*\(/.test(fn.maskedBody)) return true;
  if (/\bowner\s*=/.test(fn.maskedBody) && fn.name !== "constructor") return true;
  if (/_mint\s*\(/.test(fn.maskedBody) && isExternallyCallable(fn) && !isViewLike(fn)) return true;
  return false;
}

export function usesBalanceOfThis(masked: string): boolean {
  return (
    /balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)/.test(masked) ||
    /address\s*\(\s*this\s*\)\s*\.balance/.test(masked)
  );
}

export function usesSpotPrice(masked: string): boolean {
  return (
    /\bgetReserves\s*\(/.test(masked) ||
    /\blatestAnswer\s*\(/.test(masked) ||
    /\blatestRoundData\s*\(/.test(masked) ||
    /\bslot0\s*\(/.test(masked) ||
    /\bconsult\s*\(/.test(masked)
  );
}

export function hasFreshnessCheck(masked: string): boolean {
  return (
    /\bupdatedAt\b/.test(masked) ||
    /\bansweredInRound\b/.test(masked) ||
    /\bheartbeat\b/.test(masked) ||
    /\bstale\b/i.test(masked) ||
    /\bsequencer\b/i.test(masked)
  );
}
