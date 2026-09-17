import type { JsLanguage, JsxRisk, ParsedAssignment, ParsedCall, ParsedImport, ParsedModule } from "./ir.js";
import { looksTainted } from "./helpers.js";

const CALL_RE = /([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\(([^)]{0,220})\)/g;

function lineHits(content: string): { line: number; text: string }[] {
  return content.split(/\r?\n/).map((text, idx) => ({ line: idx + 1, text }));
}

/**
 * IR-lite for .js/.ts when the TypeScript parser is skipped or throws.
 * Looser than ts-ast (may false-positive sanitizers). Confidence is capped at 75.
 */
export function parseJsRegex(path: string, content: string, language: JsLanguage): ParsedModule {
  const imports: ParsedImport[] = [];
  const calls: ParsedCall[] = [];
  const assignments: ParsedAssignment[] = [];
  const jsxRisks: JsxRisk[] = [];

  for (const { line, text } of lineHits(content)) {
    const requireMatch = text.match(/require\(\s*['"]([^'"]+)['"]\s*\)/);
    if (requireMatch?.[1]) {
      const names = [...text.matchAll(/\{\s*([^}]+)\s*\}/g)].flatMap((m) =>
        (m[1] ?? "")
          .split(",")
          .map((p) => p.trim().split(/\s+as\s+|\s+/).pop() ?? "")
          .filter(Boolean),
      );
      imports.push({ module: requireMatch[1], names });
    }
    const importMatch = text.match(/from\s+['"]([^'"]+)['"]/);
    if (importMatch?.[1] && /\bimport\b/.test(text)) {
      imports.push({ module: importMatch[1], names: [] });
    }

    const assign = text.match(/([A-Za-z_$][\w$]*)\s*=\s*(.+)$/);
    if (assign?.[1]) {
      assignments.push({ target: assign[1], line, valuePreview: assign[2]?.slice(0, 220) });
    }

    if (/\.innerHTML\s*=/.test(text) || /\[['\"]innerHTML['\"]\]\s*=/.test(text)) {
      jsxRisks.push({ kind: "innerhtml", line, proven: true });
      assignments.push({ target: "innerHTML", line, valuePreview: text.slice(0, 220) });
    }
    if (/dangerouslySetInnerHTML/.test(text)) {
      jsxRisks.push({ kind: "dangerouslySetInnerHTML", line, proven: true });
    }
    if (/\beval\s*\(/.test(text)) jsxRisks.push({ kind: "eval", line, proven: true });
    if (/\bnew\s+Function\b|\bFunction\s*\(/.test(text)) jsxRisks.push({ kind: "newFunction", line, proven: true });
    if (/\bdocument\.write(ln)?\s*\(/.test(text)) jsxRisks.push({ kind: "document.write", line, proven: true });
    if (/\bchild_process\b/.test(text) && /\b(exec|execSync|spawn|spawnSync)\b/.test(text)) {
      jsxRisks.push({ kind: "child_process", line, proven: true });
    }
    if (/\b(exec|execSync)\s*\(/.test(text) && (looksTainted(text) || /\+|\$\{/.test(text))) {
      jsxRisks.push({ kind: "child_process", line, proven: true });
    }

    CALL_RE.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = CALL_RE.exec(text)) !== null) {
      const calleeText = match[1] ?? "";
      const name = calleeText.split(".").pop() ?? calleeText;
      calls.push({
        name,
        calleeText,
        argsPreview: match[2] ?? "",
        firstArg: (match[2] ?? "").split(",")[0]?.trim(),
        line,
        col: (match.index ?? 0) + 1,
      });
    }
  }

  return { path, language, parser: "regex-fallback", imports, calls, assignments, jsxRisks };
}
