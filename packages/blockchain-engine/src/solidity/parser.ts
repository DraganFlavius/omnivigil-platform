import type { Mutability, ParsedContract, ParsedFunction, ParsedParameter, ParsedSource, ParsedStateVar, Visibility } from "./ir.js";
import { attachInheritedFunctions, resolveModifiers } from "./inheritance.js";
import { lineAt, maskCommentsAndStrings, matchBraces } from "./text.js";

const CONTRACT_RE =
  /\b(abstract\s+)?(contract|interface|library)\s+([A-Za-z_$][\w$]*)\s*(is\s+([^{]+?))?\s*\{/g;

const FUNCTION_RE =
  /\b(function\s+([A-Za-z_$][\w$]*)|constructor|receive|fallback|modifier\s+([A-Za-z_$][\w$]*))\s*(\([^;{]*\))\s*([^{;]*)(\{|\;)/g;

function parseVisibility(header: string): Visibility {
  if (/\bexternal\b/.test(header)) return "external";
  if (/\bpublic\b/.test(header)) return "public";
  if (/\binternal\b/.test(header)) return "internal";
  if (/\bprivate\b/.test(header)) return "private";
  return "default";
}

function parseMutability(header: string): Mutability {
  if (/\bpure\b/.test(header)) return "pure";
  if (/\bview\b/.test(header)) return "view";
  if (/\bpayable\b/.test(header)) return "payable";
  return "nonpayable";
}

function parseParameters(raw: string): ParsedParameter[] {
  const inner = raw.trim().replace(/^\(/, "").replace(/\)$/, "").trim();
  if (!inner) return [];
  return inner.split(",").map((part) => {
    const bits = part.trim().split(/\s+/);
    const name = bits.length > 1 ? bits[bits.length - 1]! : "";
    const type = bits.slice(0, Math.max(1, bits.length - 1)).join(" ");
    return { name, type };
  });
}

function parseModifiers(header: string): string[] {
  const cleaned = header
    .replace(/\b(public|external|internal|private|virtual|override|pure|view|payable|returns)\b/g, " ")
    .replace(/\([^)]*\)/g, " ");
  return cleaned
    .split(/\s+/)
    .map((t) => t.trim())
    .filter((t) => /^[A-Za-z_$][\w$]*$/.test(t));
}

function parseStateVar(line: string, lineNo: number): ParsedStateVar | null {
  const trimmed = line.trim();
  if (!trimmed.endsWith(";")) return null;
  if (
    /^(function|event|error|modifier|constructor|receive|fallback|struct|enum|using|type|import|pragma)\b/.test(
      trimmed,
    )
  ) {
    return null;
  }
  const mapping = trimmed.match(
    /^mapping\s*\([\s\S]*\)\s+(public|private|internal)\s+(?:(?:constant|immutable)\s+)?([A-Za-z_$][\w$]*)\s*;$/,
  );
  if (mapping?.[1] && mapping[2]) {
    return {
      name: mapping[2],
      type: "mapping",
      visibility: mapping[1] as Visibility,
      constant: false,
      immutable: false,
      line: lineNo,
    };
  }
  const vis: Visibility = parseVisibility(trimmed);
  const constant = /\bconstant\b/.test(trimmed);
  const immutable = /\bimmutable\b/.test(trimmed);
  const noSemi = trimmed.slice(0, -1).trim();
  const nameMatch = noSemi.match(/([A-Za-z_$][\w$]*)(?:\s*=\s*[^;]+)?$/);
  if (!nameMatch) return null;
  const name = nameMatch[1]!;
  if (["public", "private", "internal", "constant", "immutable", "override"].includes(name)) {
    return null;
  }
  return {
    name,
    type: noSemi.replace(new RegExp(`\\b${name}\\b.*$`), "").trim(),
    visibility: vis,
    constant,
    immutable,
    line: lineNo,
  };
}

function extractStateVariables(
  source: string,
  masked: string,
  bodyStart: number,
  bodyEnd: number,
): ParsedStateVar[] {
  const vars: ParsedStateVar[] = [];
  let depth = 1;
  let stmtStart = bodyStart;
  for (let i = bodyStart; i < bodyEnd; i += 1) {
    const ch = masked[i];
    if (ch === "{") depth += 1;
    else if (ch === "}") {
      depth -= 1;
      if (depth === 0) break;
    } else if (ch === ";" && depth === 1) {
      const stmt = masked.slice(stmtStart, i + 1);
      const parsed = parseStateVar(stmt, lineAt(source, stmtStart));
      if (parsed) vars.push(parsed);
      stmtStart = i + 1;
    }
  }
  return vars;
}

function parseFunctions(
  contractSource: string,
  bodyStart: number,
  bodyEnd: number,
  maskedFull: string,
): {
  functions: ParsedFunction[];
  stateVariables: ParsedStateVar[];
  events: string[];
} {
  const functions: ParsedFunction[] = [];
  const events: string[] = [];
  const bodyMasked = maskedFull.slice(bodyStart);
  FUNCTION_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = FUNCTION_RE.exec(bodyMasked)) !== null) {
    const absStart = bodyStart + match.index;
    const header = `${match[1] ?? ""} ${match[4] ?? ""} ${match[5] ?? ""}`;
    const opener = match[6];
    let name = match[2] ?? match[3] ?? "";
    let kind: ParsedFunction["kind"] = "function";
    if (match[1] === "constructor") {
      name = "constructor";
      kind = "constructor";
    } else if (match[1] === "receive") {
      name = "receive";
      kind = "receive";
    } else if (match[1] === "fallback") {
      name = "fallback";
      kind = "fallback";
    } else if (match[1]?.startsWith("modifier")) {
      kind = "modifier";
      name = match[3] ?? name;
    }
    let endIndex = absStart + match[0].length - 1;
    let body = "";
    if (opener === "{") {
      const openAt = maskedFull.indexOf("{", absStart);
      const closeAt = matchBraces(maskedFull, openAt);
      if (closeAt < 0) continue;
      endIndex = closeAt;
      body = contractSource.slice(openAt + 1, closeAt);
      FUNCTION_RE.lastIndex = closeAt - bodyStart;
    }
    const modifiers = parseModifiers(match[5] ?? "");
    functions.push({
      name,
      kind,
      visibility: kind === "constructor" ? "public" : parseVisibility(header),
      mutability: parseMutability(header),
      modifiers,
      parameters: parseParameters(match[4] ?? "()"),
      body,
      maskedBody: maskCommentsAndStrings(body),
      startLine: lineAt(contractSource, absStart),
      endLine: lineAt(contractSource, endIndex),
      isVirtual: /\bvirtual\b/.test(header),
      isOverride: /\boverride\b/.test(header),
      externalCalls: [],
      storageWrites: [],
      modifiersResolved: resolveModifiers(modifiers),
    });
  }

  const eventRe = /\bevent\s+([A-Za-z_$][\w$]*)\s*\(/g;
  let ev: RegExpExecArray | null;
  while ((ev = eventRe.exec(bodyMasked)) !== null) {
    events.push(ev[1]!);
  }

  const stateVariables = extractStateVariables(contractSource, maskedFull, bodyStart, bodyEnd);

  return { functions, stateVariables, events };
}

export function parseSolidity(path: string, source: string): ParsedSource {
  const masked = maskCommentsAndStrings(source);
  const contracts: ParsedContract[] = [];
  const pragma = source.match(/pragma\s+solidity\s+([^;]+);/)?.[1]?.trim();
  CONTRACT_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = CONTRACT_RE.exec(masked)) !== null) {
    const openAt = match.index + match[0].length - 1;
    const closeAt = matchBraces(masked, openAt);
    if (closeAt < 0) continue;
    const kind = match[2] as ParsedContract["kind"];
    const name = match[3]!;
    const inheritance = (match[5] ?? "")
      .split(",")
      .map((s) => s.trim().replace(/\(.*\)/, "").trim())
      .filter(Boolean);
    const inner = parseFunctions(source, openAt + 1, closeAt, masked);
    const contractSource = source.slice(match.index, closeAt + 1);
    contracts.push({
      name,
      kind,
      abstract: Boolean(match[1]),
      inheritance,
      filePath: path,
      startLine: lineAt(source, match.index),
      endLine: lineAt(source, closeAt),
      source: contractSource,
      stateVariables: inner.stateVariables,
      functions: inner.functions,
      events: inner.events,
      usesReentrancyGuard: /\bReentrancyGuard\b/.test(inheritance.join(" ")) || /\bnonReentrant\b/.test(contractSource),
      usesOwnable: /\bOwnable\b/.test(inheritance.join(" ")),
      usesUups: /\bUUPSUpgradeable\b/.test(inheritance.join(" ")),
      usesInitializable: /\bInitializable\b/.test(inheritance.join(" ")),
      parser: "regex-fallback",
      linearizedBases: [name, ...inheritance],
      inheritedFunctions: [],
      astCompileOk: false,
    });
    CONTRACT_RE.lastIndex = closeAt + 1;
  }
  return { path, pragma, contracts };
}

export function parseSources(files: { path: string; content: string }[]): ParsedContract[] {
  return attachInheritedFunctions(files.flatMap((file) => parseSolidity(file.path, file.content).contracts));
}
