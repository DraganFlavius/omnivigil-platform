import { findingsFromHits } from "../findings.js";
import { languageOf } from "../languages.js";
import type { EngineFindingDraft, SourceFile } from "../types.js";
import type { ParseJsOptions } from "../js/parse.js";
import { walkGo, walkJava, walkPython } from "./polyglot-walkers.js";
import { walkTypeScript } from "./typescript-walker.js";

export function runSast(files: SourceFile[], opts: ParseJsOptions = {}): EngineFindingDraft[] {
  const hits = files.flatMap((file) => {
    const lang = languageOf(file);
    if (lang === "typescript" || lang === "javascript") return walkTypeScript(file, opts);
    if (lang === "python") return walkPython(file);
    if (lang === "go") return walkGo(file);
    if (lang === "java") return walkJava(file);
    return [];
  });
  return findingsFromHits(hits);
}
