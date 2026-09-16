export type CallDialect = "python" | "go" | "java";

export interface ExtractedCall {
  name: string;
  args: string;
  startLine: number;
  endLine: number;
  isConstructor: boolean;
}

const KEYWORDS = new Set([
  "if",
  "for",
  "while",
  "switch",
  "catch",
  "elif",
  "else",
  "return",
  "func",
  "function",
  "with",
  "match",
  "select",
  "range",
  "defer",
  "go",
  "make",
  "new",
  "len",
  "append",
  "def",
  "class",
  "lambda",
  "assert",
  "print",
  "super",
  "this",
  "synchronized",
]);

function countNewlines(text: string): number {
  let n = 0;
  for (const ch of text) if (ch === "\n") n += 1;
  return n;
}

function skipQuoted(source: string, start: number, quote: string): number {
  let i = start + quote.length;
  while (i < source.length) {
    if (source[i] === "\\") {
      i += 2;
      continue;
    }
    if (source.startsWith(quote, i)) return i + quote.length;
    i += 1;
  }
  return source.length;
}

function skipLineComment(source: string, start: number): number {
  let i = start;
  while (i < source.length && source[i] !== "\n") i += 1;
  return i;
}

function skipBlockComment(source: string, start: number): number {
  const end = source.indexOf("*/", start + 2);
  return end === -1 ? source.length : end + 2;
}

/** Advance past a comment or string; returns `i` when the current char is code. */
export function skipTrivia(source: string, i: number, dialect: CallDialect): number {
  const c = source[i];
  if (!c) return i;

  if (dialect === "python") {
    if (c === "#") return skipLineComment(source, i);
    if (source.startsWith("'''", i) || source.startsWith('"""', i)) {
      return skipQuoted(source, i, source.slice(i, i + 3));
    }
    if ((c === "f" || c === "F" || c === "r" || c === "R" || c === "b" || c === "B") &&
      (source[i + 1] === "'" || source[i + 1] === '"')) {
      return skipQuoted(source, i + 1, source[i + 1]!);
    }
    if (c === "'" || c === '"') return skipQuoted(source, i, c);
    return i;
  }

  if (c === "/" && source[i + 1] === "/") return skipLineComment(source, i);
  if (c === "/" && source[i + 1] === "*") return skipBlockComment(source, i);
  if (dialect === "go" && c === "`") return skipQuoted(source, i, "`");
  if (c === "'" || c === '"') return skipQuoted(source, i, c);
  return i;
}

function readIdentBack(source: string, from: number): { ident: string; j: number } | null {
  let j = from;
  const end = j;
  while (j >= 0 && /[A-Za-z0-9_$]/.test(source[j]!)) j -= 1;
  const ident = source.slice(j + 1, end + 1);
  if (!ident || !/^[A-Za-z_]/.test(ident)) return null;
  return { ident, j };
}

function dottedNameBefore(source: string, parenIndex: number): { name: string; nameStart: number } | null {
  let j = parenIndex - 1;
  while (j >= 0 && /[ \t]/.test(source[j]!)) j -= 1;
  const parts: string[] = [];
  let nameStart = j + 1;
  while (j >= 0) {
    const ident = readIdentBack(source, j);
    if (!ident) break;
    parts.unshift(ident.ident);
    nameStart = ident.j + 1;
    j = ident.j;
    while (j >= 0 && /[ \t]/.test(source[j]!)) j -= 1;
    if (source[j] !== ".") break;
    j -= 1;
    while (j >= 0 && /[ \t]/.test(source[j]!)) j -= 1;
    if (j < 0 || !/[A-Za-z0-9_$]/.test(source[j]!)) break;
  }
  if (parts.length === 0) return null;
  const name = parts.join(".");
  if (KEYWORDS.has(name)) return null;
  return { name, nameStart };
}

function readArgs(
  source: string,
  openParen: number,
  startLine: number,
  dialect: CallDialect,
): { args: string; endLine: number } {
  let i = openParen + 1;
  let depth = 1;
  let line = startLine;
  const start = i;
  while (i < source.length && depth > 0) {
    const skipped = skipTrivia(source, i, dialect);
    if (skipped > i) {
      line += countNewlines(source.slice(i, skipped));
      i = skipped;
      continue;
    }
    const c = source[i]!;
    if (c === "\n") line += 1;
    if (c === "(") depth += 1;
    else if (c === ")") {
      depth -= 1;
      if (depth === 0) break;
    }
    i += 1;
  }
  return { args: source.slice(start, i).trim(), endLine: line };
}

function looksLikeDefinition(source: string, nameStart: number): boolean {
  const prefix = source.slice(Math.max(0, nameStart - 24), nameStart);
  return /\b(def|class|func|function|fn|interface|enum|record)\s+$/.test(prefix);
}

/**
 * Brace-aware call extractor. Not a full compiler frontend — it walks source
 * while skipping strings/comments and records dotted callees with argument text.
 */
export function extractCalls(source: string, dialect: CallDialect): ExtractedCall[] {
  const calls: ExtractedCall[] = [];
  let i = 0;
  let line = 1;
  while (i < source.length) {
    const skipped = skipTrivia(source, i, dialect);
    if (skipped > i) {
      line += countNewlines(source.slice(i, skipped));
      i = skipped;
      continue;
    }
    const c = source[i]!;
    if (c === "\n") {
      line += 1;
      i += 1;
      continue;
    }
    if (c === "(") {
      const found = dottedNameBefore(source, i);
      if (found && !KEYWORDS.has(found.name) && !looksLikeDefinition(source, found.nameStart)) {
        const { args, endLine } = readArgs(source, i, line, dialect);
        const before = source.slice(Math.max(0, found.nameStart - 8), found.nameStart);
        calls.push({
          name: found.name,
          args,
          startLine: line,
          endLine,
          isConstructor: /\bnew\s+$/.test(before),
        });
      }
    }
    i += 1;
  }
  return calls;
}

export function firstArg(args: string): string {
  let depth = 0;
  for (let i = 0; i < args.length; i += 1) {
    const c = args[i]!;
    if (c === "(" || c === "[" || c === "{") depth += 1;
    else if (c === ")" || c === "]" || c === "}") depth -= 1;
    else if (c === "," && depth === 0) return args.slice(0, i).trim();
  }
  return args.trim();
}

export function isStringLiteral(expr: string): boolean {
  const t = expr.trim();
  return /^([fFrRbB]{0,2})(['"`]).*\2$/.test(t) || /^`[\s\S]*`$/.test(t);
}

export function pythonTainted(args: string): boolean {
  return /\brequest\.(args|GET|POST|form|json|data|files|values|headers|cookies|query_params)\b/.test(
    args,
  );
}

export function goTainted(args: string): boolean {
  return /\br\.(URL|FormValue|PostFormValue|Header|Body|Cookie|PathValue)\b/.test(args);
}

export function javaTainted(args: string): boolean {
  return /\b(getParameter|getHeader|getQueryString|getCookies|getInputStream)\s*\(/.test(args);
}
