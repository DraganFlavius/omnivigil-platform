export type Visibility = "public" | "external" | "internal" | "private" | "default";
export type Mutability = "pure" | "view" | "payable" | "nonpayable";
export type SolidityParserId = "solc-ast" | "regex-fallback";

export interface ExternalCallFact {
  kind: "call" | "delegatecall" | "staticcall" | "highlevel";
  name?: string;
  /** Identifier of the callee object for low-level calls (`target.delegatecall`). */
  baseName?: string;
  srcStart: number;
  srcEnd: number;
  line: number;
}

export interface StorageWriteFact {
  name: string;
  srcStart: number;
  srcEnd: number;
  line: number;
}

export interface ResolvedModifier {
  name: string;
  args: string[];
  hasNonReentrantSemantics: boolean;
  /** Proven msg.sender/owner (or role) gate in the modifier body. Name alone is not proof on solc-ast. */
  hasAuthSemantics: boolean;
  /** Proven initialized/_initialized write or _disableInitializers in the modifier body. */
  hasInitializerSemantics: boolean;
}

export interface ParsedParameter {
  name: string;
  type: string;
}

export interface ParsedStateVar {
  name: string;
  type: string;
  visibility: Visibility;
  constant: boolean;
  immutable: boolean;
  line: number;
}

export interface ParsedFunction {
  name: string;
  kind: "function" | "constructor" | "fallback" | "receive" | "modifier";
  visibility: Visibility;
  mutability: Mutability;
  modifiers: string[];
  parameters: ParsedParameter[];
  body: string;
  maskedBody: string;
  startLine: number;
  endLine: number;
  isVirtual: boolean;
  isOverride: boolean;
  externalCalls: ExternalCallFact[];
  storageWrites: StorageWriteFact[];
  modifiersResolved: ResolvedModifier[];
  /** Set when solc AST contains Yul/assembly that was not lowered to call/write facts. */
  hasUninterpretedAssembly?: boolean;
  inheritedFrom?: string;
  /** solc-ast: tx.origin compared to owner/admin/msg.sender in this body (not a comment). */
  usesTxOriginAuth?: boolean;
  /** solc-ast FunctionCall names (Identifier or MemberAccess), excluding require/assert builtins. */
  callNames?: string[];
  /** solc-ast: updatedAt/heartbeat/stale compared in a binary condition (not a function name). */
  usesFreshnessCheck?: boolean;
}

export interface ParsedContract {
  name: string;
  kind: "contract" | "interface" | "library";
  abstract: boolean;
  inheritance: string[];
  filePath: string;
  startLine: number;
  endLine: number;
  source: string;
  stateVariables: ParsedStateVar[];
  functions: ParsedFunction[];
  events: string[];
  usesReentrancyGuard: boolean;
  usesOwnable: boolean;
  usesUups: boolean;
  usesInitializable: boolean;
  parser: SolidityParserId;
  solcVersion?: string;
  linearizedBases: string[];
  inheritedFunctions: ParsedFunction[];
  astCompileOk: boolean;
}

export interface ParsedSource {
  path: string;
  pragma?: string;
  contracts: ParsedContract[];
}
