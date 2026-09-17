import type { Hit, SourceFile } from "../types.js";
import type { ParsedModule } from "./ir.js";
import { jsLanguageOf } from "./ir.js";
import { parseTsAst } from "./ts-ast.js";
import { parseJsRegex } from "./regex-fallback.js";
import { detectFromParsedModule, regexExtraLineHits } from "./detect.js";

export interface ParseJsOptions {
  skipTsAst?: boolean;
}

export function parseJsModule(file: SourceFile, opts: ParseJsOptions = {}): ParsedModule | undefined {
  let language = jsLanguageOf(file.path);
  if (!language) return undefined;
  if (language === "ts" && looksLikeJsx(file.content)) language = "tsx";
  if (opts.skipTsAst) return parseJsRegex(file.path, file.content, language);
  try {
    return parseTsAst(file.path, file.content, language);
  } catch {
    return parseJsRegex(file.path, file.content, language);
  }
}

function looksLikeJsx(content: string): boolean {
  return /<[A-Za-z][\w]*(\s|\/|>)/.test(content) && (/<\/[A-Za-z]/.test(content) || /dangerouslySetInnerHTML/.test(content));
}

export function walkTypeScript(file: SourceFile, opts: ParseJsOptions = {}): Hit[] {
  const parsed = parseJsModule(file, opts);
  if (!parsed) return [];
  const hits = detectFromParsedModule(parsed, file);
  if (parsed.parser === "regex-fallback") hits.push(...regexExtraLineHits(file));
  return hits;
}
