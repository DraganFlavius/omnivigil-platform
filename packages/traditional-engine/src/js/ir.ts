export type JsParserId = "ts-ast" | "regex-fallback";

export type JsLanguage = "ts" | "tsx" | "js" | "jsx";

export interface ParsedImport {
  module: string;
  names: string[];
}

export interface ParsedCall {
  name: string;
  calleeText: string;
  argsPreview: string;
  firstArg?: string;
  /** ts-ast: first argument is a string/no-sub template literal. */
  firstArgLiteral?: boolean;
  line: number;
  col: number;
}

export interface ParsedAssignment {
  target: string;
  line: number;
  /** Truncated RHS; extra field so detectors can match taint without a second IR. */
  valuePreview?: string;
}

export type JsxRiskKind =
  | "innerhtml"
  | "dangerouslySetInnerHTML"
  | "eval"
  | "newFunction"
  | "child_process"
  | "document.write";

export interface JsxRisk {
  kind: JsxRiskKind;
  line: number;
  /** False when the sink is only suspected (unproven alias). */
  proven?: boolean;
}

export interface ParsedModule {
  path: string;
  language: JsLanguage;
  parser: JsParserId;
  imports: ParsedImport[];
  calls: ParsedCall[];
  assignments: ParsedAssignment[];
  jsxRisks: JsxRisk[];
}

export function jsLanguageOf(path: string): JsLanguage | undefined {
  const base = path.replace(/\\/g, "/").toLowerCase().split("/").pop() ?? path.toLowerCase();
  if (base.endsWith(".tsx")) return "tsx";
  if (base.endsWith(".jsx")) return "jsx";
  if (base.endsWith(".mts") || base.endsWith(".cts") || base.endsWith(".ts")) return "ts";
  if (base.endsWith(".mjs") || base.endsWith(".cjs") || base.endsWith(".js")) return "js";
  return undefined;
}
