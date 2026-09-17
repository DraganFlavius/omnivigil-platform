import type {
  ExternalCallFact,
  Mutability,
  ParsedContract,
  ParsedFunction,
  ParsedParameter,
  ParsedStateVar,
  ResolvedModifier,
  SolidityParserId,
  StorageWriteFact,
  Visibility,
} from "./ir.js";
import { attachInheritedFunctions } from "./inheritance.js";
import { lineAt, maskCommentsAndStrings } from "./text.js";

export interface SolcAstNode {
  id?: number;
  nodeType?: string;
  src?: string;
  name?: string;
  nodes?: SolcAstNode[];
  [key: string]: unknown;
}

export interface SolcStandardJsonOutput {
  compiler?: { version?: string };
  errors?: Array<{
    severity?: string;
    message?: string;
    formattedMessage?: string;
    sourceLocation?: { file?: string };
  }>;
  sources?: Record<string, { ast?: SolcAstNode; id?: number }>;
}

export interface AstParseResult {
  contracts: ParsedContract[];
  parser: SolidityParserId;
  solcVersion?: string;
  compileErrors: string[];
  astCompileOk: boolean;
}

interface SrcSpan {
  start: number;
  length: number;
  fileIndex: number;
}

const CALL_MEMBERS = new Set(["call", "delegatecall", "staticcall"]);
const VALUE_SEND_MEMBERS = new Set(["transfer", "send"]);
const SKIP_CALL_IDS = new Set([
  "require",
  "assert",
  "revert",
  "keccak256",
  "sha256",
  "ripemd160",
  "ecrecover",
  "addmod",
  "mulmod",
  "selfdestruct",
  "suicide",
  "gasleft",
  "blockhash",
  "blobhash",
]);
const SKIP_MEMBERS = new Set([
  "push",
  "pop",
  "length",
  "balance",
  "code",
  "codehash",
  "wrap",
  "unwrap",
  "decode",
  "encode",
  "encodePacked",
  "encodeWithSelector",
  "encodeWithSignature",
  "encodeCall",
  "selector",
]);

function parseSrc(src: string | undefined): SrcSpan | null {
  if (!src) return null;
  const parts = src.split(":");
  const start = Number(parts[0]);
  const length = Number(parts[1]);
  const fileIndex = Number(parts[2] ?? 0);
  if (!Number.isFinite(start) || !Number.isFinite(length)) return null;
  return { start, length, fileIndex: Number.isFinite(fileIndex) ? fileIndex : 0 };
}

function asNode(value: unknown): SolcAstNode | null {
  if (!value || typeof value !== "object") return null;
  const node = value as SolcAstNode;
  return typeof node.nodeType === "string" ? node : null;
}

function childNodes(node: SolcAstNode): SolcAstNode[] {
  const out: SolcAstNode[] = [];
  for (const value of Object.values(node)) {
    if (Array.isArray(value)) {
      for (const item of value) {
        const child = asNode(item);
        if (child) out.push(child);
      }
    } else {
      const child = asNode(value);
      if (child) out.push(child);
    }
  }
  return out;
}

function indexById(root: SolcAstNode, map: Map<number, SolcAstNode>): void {
  if (typeof root.id === "number") map.set(root.id, root);
  for (const child of childNodes(root)) indexById(child, map);
}

function visibilityOf(raw: unknown): Visibility {
  const v = String(raw ?? "");
  if (v === "external" || v === "public" || v === "internal" || v === "private") return v;
  return "default";
}

function mutabilityOf(raw: unknown): Mutability {
  const v = String(raw ?? "");
  if (v === "pure" || v === "view" || v === "payable") return v;
  return "nonpayable";
}

function functionKind(node: SolcAstNode): ParsedFunction["kind"] {
  const kind = String(node.kind ?? "function");
  if (kind === "constructor" || kind === "fallback" || kind === "receive" || kind === "function") return kind;
  if (node.nodeType === "ModifierDefinition") return "modifier";
  return "function";
}

function unwrapCallee(node: SolcAstNode | null): SolcAstNode | null {
  let cur = node;
  while (cur?.nodeType === "FunctionCallOptions") {
    cur = asNode(cur.expression);
  }
  return cur;
}

function identifierName(node: SolcAstNode | null): string | undefined {
  if (!node) return undefined;
  if (node.nodeType === "Identifier" && typeof node.name === "string") return node.name;
  if (node.nodeType === "MemberAccess" && typeof node.memberName === "string") return node.memberName;
  const base = asNode(node.baseExpression) ?? asNode(node.expression);
  return identifierName(base);
}

function identifierFromExpr(node: SolcAstNode | null): string | undefined {
  const cur = unwrapCallee(node);
  if (!cur) return undefined;
  if (cur.nodeType === "Identifier" && typeof cur.name === "string") return cur.name;
  if (cur.nodeType === "MemberAccess") {
    const member = String(cur.memberName ?? "");
    if (member) return member;
    return identifierFromExpr(asNode(cur.expression));
  }
  if (cur.nodeType === "FunctionCall") {
    const args = Array.isArray(cur.arguments) ? cur.arguments : [];
    const first = asNode(args[0]);
    if (first) return identifierFromExpr(first);
  }
  return identifierName(cur);
}

function functionCallName(node: SolcAstNode): string | undefined {
  if (node.nodeType !== "FunctionCall") return undefined;
  const callee = unwrapCallee(asNode(node.expression));
  if (!callee) return undefined;
  if (callee.nodeType === "Identifier") {
    const name = String(callee.name ?? "");
    if (!name || SKIP_CALL_IDS.has(name)) return undefined;
    return name;
  }
  if (callee.nodeType === "MemberAccess") {
    const member = String(callee.memberName ?? "");
    if (!member || SKIP_MEMBERS.has(member)) return undefined;
    return member;
  }
  return undefined;
}

function classifyCall(node: SolcAstNode): Omit<ExternalCallFact, "srcStart" | "srcEnd" | "line"> | null {
  if (node.nodeType !== "FunctionCall") return null;
  const kind = String(node.kind ?? "functionCall");
  if (kind === "typeConversion" || kind === "structConstructorCall") return null;
  const callee = unwrapCallee(asNode(node.expression));
  if (!callee) return null;
  if (callee.nodeType === "Identifier") {
    const name = String(callee.name ?? "");
    if (SKIP_CALL_IDS.has(name)) return null;
    return null;
  }
  if (callee.nodeType === "MemberAccess") {
    const member = String(callee.memberName ?? "");
    if (CALL_MEMBERS.has(member)) {
      return {
        kind: member as "call" | "delegatecall" | "staticcall",
        name: member,
        baseName: identifierFromExpr(asNode(callee.expression)),
      };
    }
    if (VALUE_SEND_MEMBERS.has(member)) {
      return { kind: "call", name: member, baseName: identifierFromExpr(asNode(callee.expression)) };
    }
    if (SKIP_MEMBERS.has(member)) return null;
    return { kind: "highlevel", name: member };
  }
  return null;
}

function storageWriteName(node: SolcAstNode | null, state: Set<string>): string | null {
  if (!node) return null;
  if (node.nodeType === "Identifier") {
    const name = String(node.name ?? "");
    return state.has(name) ? name : null;
  }
  if (node.nodeType === "IndexAccess") {
    return storageWriteName(asNode(node.baseExpression) ?? asNode(node.base), state);
  }
  if (node.nodeType === "MemberAccess") {
    return storageWriteName(asNode(node.expression), state);
  }
  if (node.nodeType === "TupleExpression") {
    const comps = Array.isArray(node.components) ? node.components : [];
    for (const c of comps) {
      const name = storageWriteName(asNode(c), state);
      if (name) return name;
    }
  }
  return null;
}

function walkFacts(
  node: SolcAstNode,
  source: string,
  state: Set<string>,
  acc: { calls: ExternalCallFact[]; writes: StorageWriteFact[]; assembly: boolean; callNames: string[] },
): void {
  const type = node.nodeType ?? "";
  if (type === "InlineAssembly" || type === "YulBlock" || type === "YulFunctionCall") {
    acc.assembly = true;
  }
  const span = parseSrc(typeof node.src === "string" ? node.src : undefined);
  if (type === "FunctionCall") {
    const callName = functionCallName(node);
    if (callName) acc.callNames.push(callName);
    const classified = classifyCall(node);
    if (classified && span) {
      acc.calls.push({
        ...classified,
        srcStart: span.start,
        srcEnd: span.start + span.length,
        line: lineAt(source, span.start),
      });
    }
  }
  if (type === "Assignment") {
    const name = storageWriteName(asNode(node.leftHandSide), state);
    if (name && span) {
      acc.writes.push({
        name,
        srcStart: span.start,
        srcEnd: span.start + span.length,
        line: lineAt(source, span.start),
      });
    }
  }
  if (type === "UnaryOperation" && /\+\+|--/.test(String(node.operator ?? ""))) {
    const name = storageWriteName(asNode(node.subExpression) ?? asNode(node.expression), state);
    if (name && span) {
      acc.writes.push({
        name,
        srcStart: span.start,
        srcEnd: span.start + span.length,
        line: lineAt(source, span.start),
      });
    }
  }
  for (const child of childNodes(node)) walkFacts(child, source, state, acc);
}

function modifierArgs(inv: SolcAstNode): string[] {
  const raw = inv.arguments;
  if (!Array.isArray(raw)) return [];
  return raw.map((item) => {
    const node = asNode(item);
    if (!node) return "";
    if (typeof node.value === "string") return node.value;
    if (typeof node.name === "string") return node.name;
    return "";
  });
}

function modifierName(inv: SolcAstNode): string {
  const named = asNode(inv.modifierName);
  if (named && typeof named.name === "string") return named.name;
  if (typeof inv.name === "string") return inv.name;
  return "";
}

function parametersOf(node: SolcAstNode): ParsedParameter[] {
  const list = asNode(node.parameters);
  const params = list && Array.isArray(list.parameters) ? list.parameters : Array.isArray(node.parameters) ? node.parameters : [];
  return params
    .map((p) => asNode(p))
    .filter((p): p is SolcAstNode => Boolean(p))
    .map((p) => ({
      name: String(p.name ?? ""),
      type: String(asNode(p.typeName)?.name ?? asNode(p.typeName)?.nodeType ?? ""),
    }));
}

function sliceBody(source: string, body: SolcAstNode | null): string {
  if (!body) return "";
  const span = parseSrc(typeof body.src === "string" ? body.src : undefined);
  if (!span) return "";
  const innerStart = source[span.start] === "{" ? span.start + 1 : span.start;
  const innerEnd = source[span.start + span.length - 1] === "}" ? span.start + span.length - 1 : span.start + span.length;
  return source.slice(innerStart, Math.max(innerStart, innerEnd));
}

const LOCK_STATE_NAMES = new Set([
  "_status",
  "status",
  "_locked",
  "locked",
  "_reentrancyGuard",
  "_guard",
  "reentrancyStatus",
  "_entered",
]);

const INIT_LOCK_NAMES = new Set(["initialized", "_initialized", "_initializing", "initializing"]);
const OWNER_IDS = new Set(["owner", "_owner", "admin", "_admin"]);

interface ComparisonFlags {
  senderOwner: boolean;
  txOriginAuth: boolean;
}

interface ModifierProof {
  hasNonReentrantSemantics: boolean;
  hasAuthSemantics: boolean;
  hasInitializerSemantics: boolean;
}

function isMember(node: SolcAstNode | null, objectName: string, member: string): boolean {
  if (!node || node.nodeType !== "MemberAccess") return false;
  if (String(node.memberName ?? "") !== member) return false;
  const obj = asNode(node.expression);
  return obj?.nodeType === "Identifier" && String(obj.name ?? "") === objectName;
}

function isNamed(node: SolcAstNode | null, names: Set<string>): boolean {
  return Boolean(node && node.nodeType === "Identifier" && names.has(String(node.name ?? "")));
}

function binarySides(node: SolcAstNode): { op: string; left: SolcAstNode; right: SolcAstNode } | null {
  if (node.nodeType !== "BinaryOperation" && node.nodeType !== "BinaryExpression") return null;
  const left = asNode(node.leftExpression) ?? asNode(node.left);
  const right = asNode(node.rightExpression) ?? asNode(node.right);
  if (!left || !right) return null;
  return { op: String(node.operator ?? ""), left, right };
}

function walkComparisons(node: SolcAstNode, acc: ComparisonFlags): void {
  const sides = binarySides(node);
  if (sides && (sides.op === "==" || sides.op === "!=")) {
    const sender = (n: SolcAstNode) => isMember(n, "msg", "sender");
    const origin = (n: SolcAstNode) => isMember(n, "tx", "origin");
    const owner = (n: SolcAstNode) => isNamed(n, OWNER_IDS);
    const gate = (n: SolcAstNode) => owner(n) || sender(n);
    if ((sender(sides.left) && owner(sides.right)) || (sender(sides.right) && owner(sides.left))) {
      acc.senderOwner = true;
    }
    if ((origin(sides.left) && gate(sides.right)) || (origin(sides.right) && gate(sides.left))) {
      acc.txOriginAuth = true;
    }
  }
  for (const child of childNodes(node)) walkComparisons(child, acc);
}

const FRESHNESS_IDS = new Set(["updatedAt", "answeredInRound", "heartbeat", "stale"]);

function nodeMentionsFreshness(node: SolcAstNode): boolean {
  if (node.nodeType === "Identifier" && FRESHNESS_IDS.has(String(node.name ?? ""))) return true;
  if (node.nodeType === "MemberAccess" && FRESHNESS_IDS.has(String(node.memberName ?? ""))) return true;
  return childNodes(node).some(nodeMentionsFreshness);
}

function walkFreshness(node: SolcAstNode, acc: { proven: boolean }): void {
  if (binarySides(node) && nodeMentionsFreshness(node)) {
    acc.proven = true;
  }
  for (const child of childNodes(node)) walkFreshness(child, acc);
}

function nodeCallsDisableInitializers(node: SolcAstNode): boolean {
  if (node.nodeType === "FunctionCall") {
    const callee = unwrapCallee(asNode(node.expression));
    if (callee?.nodeType === "Identifier" && String(callee.name ?? "") === "_disableInitializers") {
      return true;
    }
  }
  return childNodes(node).some(nodeCallsDisableInitializers);
}

/** Name is not a guard. Require a storage write to a lock/status variable in the modifier body. */
function modifierProvenGuard(mod: SolcAstNode, source: string, state: Set<string>): boolean {
  const body = asNode(mod.body);
  if (!body) return false;
  const facts = { calls: [] as ExternalCallFact[], writes: [] as StorageWriteFact[], assembly: false, callNames: [] as string[] };
  const names = new Set([...state, ...LOCK_STATE_NAMES]);
  walkFacts(body, source, names, facts);
  if (facts.writes.some((w) => LOCK_STATE_NAMES.has(w.name))) return true;
  const text = sliceBody(source, body);
  return /(_status|_locked|_reentrancyGuard|_guard|locked|reentrancyStatus)\s*=/.test(text);
}

function modifierProvenAuth(mod: SolcAstNode): boolean {
  const body = asNode(mod.body);
  if (!body) return false;
  const flags: ComparisonFlags = { senderOwner: false, txOriginAuth: false };
  walkComparisons(body, flags);
  return flags.senderOwner;
}

function modifierProvenInitializer(mod: SolcAstNode, source: string, state: Set<string>): boolean {
  const body = asNode(mod.body);
  if (!body) return false;
  if (nodeCallsDisableInitializers(body)) return true;
  const facts = { calls: [] as ExternalCallFact[], writes: [] as StorageWriteFact[], assembly: false, callNames: [] as string[] };
  const names = new Set([...state, ...INIT_LOCK_NAMES]);
  walkFacts(body, source, names, facts);
  if (facts.writes.some((w) => INIT_LOCK_NAMES.has(w.name))) return true;
  const text = sliceBody(source, body);
  return /(_initialized|initialized|_initializing)\s*=/.test(text) || /_disableInitializers/.test(text);
}

function linearizedContractIds(node: SolcAstNode): number[] {
  const ids = Array.isArray(node.linearizedBaseContracts)
    ? (node.linearizedBaseContracts as unknown[]).filter((id): id is number => typeof id === "number")
    : [];
  if (ids.length > 0) return ids;
  return typeof node.id === "number" ? [node.id] : [];
}

function collectModifierSemantics(
  contractNode: SolcAstNode,
  source: string,
  idIndex: Map<number, SolcAstNode>,
): Map<string, ModifierProof> {
  const map = new Map<string, ModifierProof>();
  for (const id of linearizedContractIds(contractNode)) {
    const base = idIndex.get(id);
    if (!base || base.nodeType !== "ContractDefinition") continue;
    const members = Array.isArray(base.nodes) ? base.nodes : [];
    const state = new Set<string>();
    for (const raw of members) {
      const member = asNode(raw);
      if (member?.nodeType === "VariableDeclaration" && member.stateVariable && typeof member.name === "string") {
        state.add(member.name);
      }
    }
    for (const raw of members) {
      const member = asNode(raw);
      if (!member || member.nodeType !== "ModifierDefinition") continue;
      const name = String(member.name ?? "");
      if (!name || map.has(name)) continue;
      map.set(name, {
        hasNonReentrantSemantics: modifierProvenGuard(member, source, state),
        hasAuthSemantics: modifierProvenAuth(member),
        hasInitializerSemantics: modifierProvenInitializer(member, source, state),
      });
    }
  }
  return map;
}

function parseFunctionLike(
  node: SolcAstNode,
  source: string,
  filePath: string,
  state: Set<string>,
  modifierSemantics: Map<string, ModifierProof>,
): ParsedFunction {
  const span = parseSrc(typeof node.src === "string" ? node.src : undefined);
  const start = span?.start ?? 0;
  const end = span ? span.start + span.length : start;
  const bodyNode = asNode(node.body);
  const body = sliceBody(source, bodyNode);
  const stateNames = new Set(state);
  const facts = { calls: [] as ExternalCallFact[], writes: [] as StorageWriteFact[], assembly: false, callNames: [] as string[] };
  if (bodyNode) walkFacts(bodyNode, source, stateNames, facts);
  const comparisons: ComparisonFlags = { senderOwner: false, txOriginAuth: false };
  if (bodyNode) walkComparisons(bodyNode, comparisons);
  const freshness = { proven: false };
  if (bodyNode) walkFreshness(bodyNode, freshness);
  const invocations = Array.isArray(node.modifiers) ? node.modifiers : [];
  const modifiersResolved: ResolvedModifier[] = invocations
    .map((inv) => asNode(inv))
    .filter((inv): inv is SolcAstNode => Boolean(inv))
    .map((inv) => {
      const name = modifierName(inv);
      const args = modifierArgs(inv);
      const fromDef = modifierSemantics.get(name);
      return {
        name,
        args,
        hasNonReentrantSemantics: fromDef?.hasNonReentrantSemantics ?? false,
        hasAuthSemantics: fromDef?.hasAuthSemantics ?? false,
        hasInitializerSemantics: fromDef?.hasInitializerSemantics ?? false,
      };
    });
  const kind = node.nodeType === "ModifierDefinition" ? "modifier" : functionKind(node);
  const name =
    kind === "constructor" ? "constructor" : kind === "receive" ? "receive" : kind === "fallback" ? "fallback" : String(node.name ?? "");
  return {
    name,
    kind,
    visibility: kind === "constructor" ? "public" : visibilityOf(node.visibility),
    mutability: mutabilityOf(node.stateMutability),
    modifiers: modifiersResolved.map((m) => m.name).filter(Boolean),
    parameters: parametersOf(node),
    body,
    maskedBody: maskCommentsAndStrings(body),
    startLine: lineAt(source, start),
    endLine: lineAt(source, Math.max(start, end - 1)),
    isVirtual: Boolean(node.virtual),
    isOverride: Boolean(node.overrides) || node.nodeType === "OverrideSpecifier",
    externalCalls: facts.calls,
    storageWrites: facts.writes,
    modifiersResolved,
    hasUninterpretedAssembly: facts.assembly,
    usesTxOriginAuth: comparisons.txOriginAuth,
    callNames: facts.callNames,
    usesFreshnessCheck: freshness.proven,
  };
}

function parseStateVar(node: SolcAstNode, source: string): ParsedStateVar | null {
  if (node.nodeType !== "VariableDeclaration" || !node.stateVariable) return null;
  const span = parseSrc(typeof node.src === "string" ? node.src : undefined);
  return {
    name: String(node.name ?? ""),
    type: String(asNode(node.typeName)?.nodeType ?? "unknown"),
    visibility: visibilityOf(node.visibility),
    constant: Boolean(node.constant),
    immutable: String(node.mutability ?? "") === "immutable",
    line: lineAt(source, span?.start ?? 0),
  };
}

function baseNames(contract: SolcAstNode): string[] {
  const bases = Array.isArray(contract.baseContracts) ? contract.baseContracts : [];
  return bases
    .map((b) => asNode(b))
    .filter((b): b is SolcAstNode => Boolean(b))
    .map((b) => {
      const named = asNode(b.baseName);
      return String(named?.name ?? b.name ?? "");
    })
    .filter(Boolean);
}

function parseContract(
  node: SolcAstNode,
  source: string,
  filePath: string,
  idIndex: Map<number, SolcAstNode>,
  solcVersion: string | undefined,
): ParsedContract | null {
  if (node.nodeType !== "ContractDefinition") return null;
  const span = parseSrc(typeof node.src === "string" ? node.src : undefined);
  const start = span?.start ?? 0;
  const end = span ? span.start + span.length : source.length;
  const contractSource = source.slice(start, end);
  const members = Array.isArray(node.nodes) ? node.nodes : [];
  const stateVariables: ParsedStateVar[] = [];
  for (const raw of members) {
    const member = asNode(raw);
    if (!member) continue;
    const sv = parseStateVar(member, source);
    if (sv) stateVariables.push(sv);
  }
  const stateNames = new Set(stateVariables.map((s) => s.name));
  const modifierSemantics = collectModifierSemantics(node, source, idIndex);
  const functions: ParsedFunction[] = [];
  const events: string[] = [];
  for (const raw of members) {
    const member = asNode(raw);
    if (!member) continue;
    if (member.nodeType === "EventDefinition" && typeof member.name === "string") {
      events.push(member.name);
      continue;
    }
    if (member.nodeType === "FunctionDefinition" || member.nodeType === "ModifierDefinition") {
      functions.push(parseFunctionLike(member, source, filePath, stateNames, modifierSemantics));
    }
  }
  const inheritance = baseNames(node);
  const linearizedIds = Array.isArray(node.linearizedBaseContracts)
    ? (node.linearizedBaseContracts as unknown[]).filter((id): id is number => typeof id === "number")
    : [];
  const linearizedBases = linearizedIds
    .map((id) => idIndex.get(id))
    .filter((n): n is SolcAstNode => Boolean(n))
    .map((n) => String(n.name ?? ""))
    .filter(Boolean);
  const name = String(node.name ?? "");
  const kindRaw = String(node.contractKind ?? "contract");
  const kind: ParsedContract["kind"] =
    kindRaw === "interface" || kindRaw === "library" ? kindRaw : "contract";
  return {
    name,
    kind,
    abstract: Boolean(node.abstract),
    inheritance,
    filePath,
    startLine: lineAt(source, start),
    endLine: lineAt(source, Math.max(start, end - 1)),
    source: contractSource,
    stateVariables,
    functions,
    events,
    usesReentrancyGuard:
      linearizedBases.some((n) => /reentrancyguard/i.test(n)) ||
      functions.some((fn) => fn.modifiersResolved.some((m) => m.hasNonReentrantSemantics)),
    usesOwnable: linearizedBases.some((n) => /ownable/i.test(n)),
    usesUups: linearizedBases.some((n) => /uups/i.test(n)),
    usesInitializable: linearizedBases.some((n) => /initializable/i.test(n)),
    parser: "solc-ast",
    solcVersion,
    linearizedBases: linearizedBases.length > 0 ? linearizedBases : [name, ...inheritance],
    inheritedFunctions: [],
    astCompileOk: true,
  };
}

function sourcesForIndex(output: SolcStandardJsonOutput, files: { path: string; content: string }[]): string[] {
  const keys = Object.keys(output.sources ?? {});
  if (keys.length > 0) return keys;
  return files.map((f) => f.path);
}

function contentFor(path: string, files: { path: string; content: string }[]): string {
  const exact = files.find((f) => f.path === path || f.path.replace(/\\/g, "/") === path.replace(/\\/g, "/"));
  if (exact) return exact.content.replace(/\r\n/g, "\n");
  const base = path.split(/[/\\]/).pop();
  const byBase = files.find((f) => f.path.split(/[/\\]/).pop() === base);
  return (byBase?.content ?? "").replace(/\r\n/g, "\n");
}

export function compileErrorsTruncated(output: SolcStandardJsonOutput, max = 5): string[] {
  const errors = (output.errors ?? []).filter((e) => (e.severity ?? "").toLowerCase() === "error");
  return errors.slice(0, max).map((e) => {
    const file = e.sourceLocation?.file ?? "";
    const msg = (e.message ?? e.formattedMessage ?? "compile error").replace(/\s+/g, " ").slice(0, 200);
    return file ? `${file}: ${msg}` : msg;
  });
}

export function contractAndFunctionNamesFromAst(output: SolcStandardJsonOutput): {
  contracts: string[];
  functions: string[];
} {
  const contracts: string[] = [];
  const functions: string[] = [];
  for (const entry of Object.values(output.sources ?? {})) {
    const ast = entry.ast;
    if (!ast) continue;
    const visit = (node: SolcAstNode) => {
      if (node.nodeType === "ContractDefinition" && node.name) contracts.push(String(node.name));
      if (node.nodeType === "FunctionDefinition") {
        const kind = String(node.kind ?? "function");
        const name =
          kind === "constructor"
            ? "constructor"
            : kind === "receive"
              ? "receive"
              : kind === "fallback"
                ? "fallback"
                : String(node.name ?? "");
        if (name) functions.push(name);
      }
      for (const child of childNodes(node)) visit(child);
    };
    visit(ast);
  }
  return { contracts, functions };
}

export function contractsFromStandardJson(
  output: SolcStandardJsonOutput,
  files: { path: string; content: string }[],
  solcVersion?: string,
): AstParseResult {
  const compileErrors = compileErrorsTruncated(output);
  const fatal = compileErrors.length > 0 && !Object.values(output.sources ?? {}).some((s) => s.ast);
  if (fatal) {
    return { contracts: [], parser: "regex-fallback", solcVersion, compileErrors, astCompileOk: false };
  }
  const idIndex = new Map<number, SolcAstNode>();
  for (const entry of Object.values(output.sources ?? {})) {
    if (entry.ast) indexById(entry.ast, idIndex);
  }
  const contracts: ParsedContract[] = [];
  const paths = sourcesForIndex(output, files);
  for (const path of paths) {
    const ast = output.sources?.[path]?.ast;
    if (!ast) continue;
    const source = contentFor(path, files);
    const visit = (node: SolcAstNode) => {
      if (node.nodeType === "ContractDefinition") {
        const parsed = parseContract(node, source, path, idIndex, solcVersion);
        if (parsed) contracts.push(parsed);
      }
      for (const child of childNodes(node)) visit(child);
    };
    visit(ast);
  }
  if (contracts.length === 0) {
    return { contracts: [], parser: "regex-fallback", solcVersion, compileErrors, astCompileOk: false };
  }
  return {
    contracts: attachInheritedFunctions(contracts),
    parser: "solc-ast",
    solcVersion,
    compileErrors,
    astCompileOk: true,
  };
}
