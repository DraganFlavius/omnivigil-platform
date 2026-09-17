import type { Severity } from "@omnivigil/core";

export interface DetectorCatalogEntry {
  id: string;
  name: string;
  family:
    | "reentrancy"
    | "access-control"
    | "oracle"
    | "flash-loan"
    | "donation"
    | "precision"
    | "upgradeability"
    | "proxy"
    | "centralization"
    | "rug-pull"
    | "bytecode"
    | "onchain"
    | "protocol"
    | "symbolic"
    | "solana"
    | "move"
    | "misc";
  swcIds: string[];
  cweIds: string[];
  owasp: string[];
  defaultSeverity: Severity;
  defaultConfidence: number;
  references: string[];
  summary: string;
  /** Known limits of this detector (regex/IR-lite, not a Slither benchmark). */
  limitations: string;
}

const swc = (id: string) => `https://swcregistry.io/docs/SWC-${id}`;
const cwe = (id: string) => `https://cwe.mitre.org/data/definitions/${id}.html`;

export const DETECTOR_CATALOG: readonly DetectorCatalogEntry[] = [
  {
    id: "reentrancy-cei",
    name: "Classic and value-call reentrancy (CEI violation)",
    family: "reentrancy",
    swcIds: ["SWC-107"],
    cweIds: ["CWE-841"],
    owasp: ["SC01-Reentrancy"],
    defaultSeverity: "critical",
    defaultConfidence: 82,
    references: [swc("107"), cwe("841")],
    summary:
      "External call or ETH transfer occurs before storage that should record the effects of the call.",
    limitations:
      "solc Standard JSON AST when available; a nonReentrant name is not a guard without a status write. Regex fallback is capped at 75.",
  },
  {
    id: "reentrancy-cross-function",
    name: "Cross-function reentrancy",
    family: "reentrancy",
    swcIds: ["SWC-107"],
    cweIds: ["CWE-841"],
    owasp: ["SC01-Reentrancy"],
    defaultSeverity: "high",
    defaultConfidence: 74,
    references: [swc("107"), cwe("841")],
    summary:
      "A public function performs an external call while sibling functions mutate the same storage without a shared guard.",
    limitations:
      "Slither's reentrancy checkers are per-function; this correlates shared state across the contract.",
  },
  {
    id: "reentrancy-readonly",
    name: "Read-only reentrancy",
    family: "reentrancy",
    swcIds: ["SWC-107"],
    cweIds: ["CWE-841"],
    owasp: ["SC01-Reentrancy"],
    defaultSeverity: "high",
    defaultConfidence: 70,
    references: [swc("107"), cwe("841")],
    summary:
      "State is inconsistent across an external call while view functions expose that state to oracles or other protocols.",
    limitations:
      "Read-only reentrancy is routinely missed by Slither, Mythril, and Aderyn on vaults and AMMs.",
  },
  {
    id: "access-control-missing",
    name: "Missing access control on privileged function",
    family: "access-control",
    swcIds: ["SWC-105", "SWC-106"],
    cweIds: ["CWE-284", "CWE-269"],
    owasp: ["SC02-Access-Control"],
    defaultSeverity: "critical",
    defaultConfidence: 80,
    references: [swc("105"), swc("106"), cwe("284")],
    summary:
      "A state-changing function that mints, upgrades, sets owner, or moves funds is public/external without an authorization modifier or msg.sender check.",
    limitations:
      "solc AST: onlyOwner name is not proof without a msg.sender/owner compare in the modifier or body. Regex fallback uses modifier names and is capped at 75.",
  },
  {
    id: "tx-origin-auth",
    name: "tx.origin used for authorization",
    family: "access-control",
    swcIds: ["SWC-115"],
    cweIds: ["CWE-284"],
    owasp: ["SC02-Access-Control"],
    defaultSeverity: "high",
    defaultConfidence: 88,
    references: [swc("115"), cwe("284")],
    summary: "Authorization compares tx.origin, which is spoofable via phishing contracts.",
    limitations:
      "solc AST flags tx.origin only when compared as an authorization gate (owner/sender), not a comment. Regex fallback is capped at 75.",
  },
  {
    id: "oracle-manipulation",
    name: "Spot oracle / manipulable price source",
    family: "oracle",
    swcIds: [],
    cweIds: ["CWE-337", "CWE-330"],
    owasp: ["SC08-Oracle-Price"],
    defaultSeverity: "high",
    defaultConfidence: 76,
    references: [cwe("337"), "https://owasp.org/www-project-smart-contract-top-10/"],
    summary:
      "Pricing uses a spot AMM reserve, a Chainlink latestAnswer without freshness/heartbeat, or a single-block TWAP.",
    limitations:
      "solc AST: FunctionCall getReserves/latestAnswer/latestRoundData/slot0 used as a mutating price without a proven updatedAt/stale compare. View-only getters are not solvency. A TWAP function name is not proof. Regex fallback is capped at 75.",
  },
  {
    id: "flash-loan-vector",
    name: "Flash-loan sensitive callback or same-tx price",
    family: "flash-loan",
    swcIds: [],
    cweIds: ["CWE-841"],
    owasp: ["SC08-Oracle-Price"],
    defaultSeverity: "high",
    defaultConfidence: 72,
    references: [cwe("841")],
    summary:
      "Flash-loan callbacks or same-transaction reserve reads can inflate collateral or drain liquidity.",
    limitations:
      "Detects Aave/Uniswap/Balancer callback names plus spot pricing in the same contract — outside default Slither detectors.",
  },
  {
    id: "donation-attack",
    name: "Donation / inflation accounting (ERC-4626 and raw balances)",
    family: "donation",
    swcIds: [],
    cweIds: ["CWE-682"],
    owasp: ["SC03-Logic-Errors"],
    defaultSeverity: "high",
    defaultConfidence: 78,
    references: [cwe("682")],
    summary:
      "Share or collateral math uses token.balanceOf(address(this)) or address(this).balance, which an attacker can inflate with a direct transfer.",
    limitations:
      "solc AST: raw balanceOf(this)/address(this).balance as NAV plus share math. convertToShares name is not proof of inflation. Regex fallback is capped at 75.",
  },
  {
    id: "precision-loss",
    name: "Integer division before multiplication / fee precision",
    family: "precision",
    swcIds: ["SWC-101"],
    cweIds: ["CWE-682"],
    owasp: ["SC03-Logic-Errors"],
    defaultSeverity: "medium",
    defaultConfidence: 70,
    references: [swc("101"), cwe("682")],
    summary: "Division precedes multiplication in share, fee, or exchange-rate math.",
    limitations:
      "Targets vault and AMM formulas, not only generic overflow (which solc0.8 already covers).",
  },
  {
    id: "upgradeability-uninitialized",
    name: "Uninitialized implementation or open initialize()",
    family: "upgradeability",
    swcIds: ["SWC-118"],
    cweIds: ["CWE-665"],
    owasp: ["SC02-Access-Control"],
    defaultSeverity: "critical",
    defaultConfidence: 80,
    references: [swc("118"), cwe("665")],
    summary:
      "initialize() is externally callable without initializer protection, or the implementation never disables initializers.",
    limitations:
      "solc AST requires an initialized/_initialized write or _disableInitializers; an initializer modifier name is not proof. Regex fallback is capped at 75.",
  },
  {
    id: "proxy-storage-collision",
    name: "Proxy storage collision",
    family: "proxy",
    swcIds: [],
    cweIds: ["CWE-1188", "CWE-653"],
    owasp: ["SC02-Access-Control"],
    defaultSeverity: "high",
    defaultConfidence: 68,
    references: [cwe("653")],
    summary:
      "A proxy-style contract stores implementation/admin in slot 0 or mixes logic storage with EIP-1967 slots unsafely.",
    limitations:
      "Slither has limited proxy-layout awareness; this flags custom slot schemes and missing storage gaps.",
  },
  {
    id: "centralization-risk",
    name: "Centralized privileged role",
    family: "centralization",
    swcIds: [],
    cweIds: ["CWE-269"],
    owasp: ["SC02-Access-Control"],
    defaultSeverity: "medium",
    defaultConfidence: 75,
    references: [cwe("269")],
    summary:
      "A single owner can pause, mint, blacklist, change tax, or upgrade without timelock or multisig signals.",
    limitations:
      "Aggregates privilege surface area rather than emitting isolated 'onlyOwner' info notes.",
  },
  {
    id: "rug-pull-pattern",
    name: "Rug-pull capable token or LP pattern",
    family: "rug-pull",
    swcIds: [],
    cweIds: ["CWE-284", "CWE-269"],
    owasp: ["SC02-Access-Control"],
    defaultSeverity: "high",
    defaultConfidence: 73,
    references: [cwe("284")],
    summary:
      "Hidden mint, uncapped tax, trading switch, blacklist, or owner-controlled liquidity removal.",
    limitations:
      "Token honeypot/rug heuristics are the domain of specialized scanners, not Slither/Mythril defaults.",
  },
  {
    id: "delegatecall-untrusted",
    name: "Unprotected or user-controlled delegatecall",
    family: "misc",
    swcIds: ["SWC-112"],
    cweIds: ["CWE-829"],
    owasp: ["SC05-Unchecked-External-Calls"],
    defaultSeverity: "critical",
    defaultConfidence: 84,
    references: [swc("112"), cwe("829")],
    summary: "delegatecall target is a parameter or storage slot writable by an untrusted caller.",
    limitations:
      "solc AST: untrusted if the delegatecall target is a parameter or storage written by an unguarded caller; immutable constructor-set targets are not flagged. No taint. Regex fallback is capped at 75.",
  },
  {
    id: "selfdestruct-reachable",
    name: "Reachable selfdestruct",
    family: "misc",
    swcIds: ["SWC-106"],
    cweIds: ["CWE-284"],
    owasp: ["SC02-Access-Control"],
    defaultSeverity: "high",
    defaultConfidence: 80,
    references: [swc("106"), cwe("284")],
    summary: "selfdestruct/suicide is reachable from a public function without strong authorization.",
    limitations: "Treats selfdestruct as an upgradeability risk on logic contracts, not only a kill-switch.",
  },
  {
    id: "unchecked-call-return",
    name: "Unchecked low-level call return",
    family: "misc",
    swcIds: ["SWC-104"],
    cweIds: ["CWE-252"],
    owasp: ["SC05-Unchecked-External-Calls"],
    defaultSeverity: "medium",
    defaultConfidence: 77,
    references: [swc("104"), cwe("252")],
    summary: "Low-level call/send return value is ignored.",
    limitations: "Paired with CEI analysis so failed calls that skip effects are distinguished.",
  },
  {
    id: "timestamp-dependence",
    name: "Dangerous timestamp dependence",
    family: "misc",
    swcIds: ["SWC-116"],
    cweIds: ["CWE-330"],
    owasp: ["SC08-Oracle-Price"],
    defaultSeverity: "low",
    defaultConfidence: 60,
    references: [swc("116"), cwe("330")],
    summary: "block.timestamp or now gates randomness, lottery, or critical settlement.",
    limitations: "Only flags when used as entropy or exclusive settlement condition, reducing noise.",
  },
  {
    id: "bytecode-dangerous-ops",
    name: "Bytecode dangerous opcode surface",
    family: "bytecode",
    swcIds: ["SWC-106", "SWC-112"],
    cweIds: ["CWE-829"],
    owasp: ["SC05-Unchecked-External-Calls"],
    defaultSeverity: "medium",
    defaultConfidence: 64,
    references: [swc("112")],
    summary:
      "Disassembly shows DELEGATECALL, SELFDESTRUCT, or CALL without a nearby CALLER authorization pattern.",
    limitations:
      "Heimdall/Panoramix-style fallback when source is missing; Slither cannot run without compilation.",
  },
  {
    id: "onchain-privilege-surface",
    name: "On-chain privilege and token-risk surface",
    family: "onchain",
    swcIds: [],
    cweIds: ["CWE-269"],
    owasp: ["SC02-Access-Control"],
    defaultSeverity: "medium",
    defaultConfidence: 70,
    references: [cwe("269")],
    summary:
      "Live owner, pause, mint, blacklist, tax, LP lock, holder concentration, and anomalous transactions.",
    limitations:
      "Combines static results with chain state — out of scope for Slither/Aderyn/Mythril.",
  },
  {
    id: "fork-vulnerable-pattern",
    name: "Vulnerable forked protocol pattern",
    family: "protocol",
    swcIds: [],
    cweIds: ["CWE-1104"],
    owasp: ["SC03-Logic-Errors"],
    defaultSeverity: "high",
    defaultConfidence: 66,
    references: [cwe("1104")],
    summary: "Code matches a known-vulnerable fork family (Uniswap V2 pair, naive ERC-4626, etc.).",
    limitations: "Fingerprint library for forked DeFi, which generic SAT/symbolic tools do not ship.",
  },
  {
    id: "solana-missing-signer",
    name: "Anchor/Solana missing signer or account constraint",
    family: "solana",
    swcIds: [],
    cweIds: ["CWE-284"],
    owasp: ["SC02-Access-Control"],
    defaultSeverity: "high",
    defaultConfidence: 60,
    references: [cwe("284")],
    summary: "Anchor instruction accounts omit Signer or has_one/constraint checks.",
    limitations: "EVM tools have zero coverage; this is a first-class skeleton for Solana.",
  },
  {
    id: "move-unconstrained-entry",
    name: "Move public entry without signer constraint",
    family: "move",
    swcIds: [],
    cweIds: ["CWE-284"],
    owasp: ["SC02-Access-Control"],
    defaultSeverity: "high",
    defaultConfidence: 58,
    references: [cwe("284")],
    summary: "Sui/Aptos public entry fun does not require a signer or capability.",
    limitations: "Move coverage is absent from Slither/Mythril/Aderyn.",
  },
] as const;

export const CATALOG_BY_ID: ReadonlyMap<string, DetectorCatalogEntry> = new Map(
  DETECTOR_CATALOG.map((entry) => [entry.id, entry]),
);

export function catalogEntry(id: string): DetectorCatalogEntry {
  const entry = CATALOG_BY_ID.get(id);
  if (!entry) {
    throw new Error(`unknown detector id: ${id}`);
  }
  return entry;
}
