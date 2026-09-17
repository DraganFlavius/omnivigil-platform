import type { JsxRisk, ParsedCall, ParsedModule } from "./ir.js";

const TAINT_RE =
  /\b(req|request)\.(query|body|params|headers|cookies|GET|POST|form|json|args|query_params)\b|\bctx\.(query|request)\b/;

const STATIC_HTML_RE = /^(['"`])(?:\\.|[^\\])*?\1$/;
const INTERPOLATED_RE = /\$\{/;
const SANITIZE_RE = /\b(sanitize|DOMPurify|escapeHtml|escapeXML|filterXSS)\b/i;
const CHILD_PROCESS_CALLEES = new Set(["exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync", "fork"]);

export function looksTainted(text: string): boolean {
  return TAINT_RE.test(text);
}

export function isStaticHtmlPreview(text: string): boolean {
  const t = text.trim();
  if (!t) return false;
  if (INTERPOLATED_RE.test(t) && t.startsWith("`")) return false;
  return STATIC_HTML_RE.test(t) || tsNoSubTemplate(t);
}

function tsNoSubTemplate(text: string): boolean {
  return /^`[^`$]*`$/.test(text.trim());
}

export function isSanitizingPreview(text: string): boolean {
  return SANITIZE_RE.test(text);
}

export function htmlSinkRisks(mod: ParsedModule): JsxRisk[] {
  return mod.jsxRisks.filter(
    (risk) =>
      (risk.kind === "innerhtml" ||
        risk.kind === "dangerouslySetInnerHTML" ||
        risk.kind === "document.write") &&
      risk.proven !== false,
  );
}

export function evalRisks(mod: ParsedModule): JsxRisk[] {
  return mod.jsxRisks.filter((risk) => risk.kind === "eval" || risk.kind === "newFunction");
}

export function childProcessRisks(mod: ParsedModule): JsxRisk[] {
  return mod.jsxRisks.filter((risk) => risk.kind === "child_process");
}

export function importedChildProcess(mod: ParsedModule): boolean {
  return mod.imports.some((entry) => entry.module.replace(/\\/g, "/") === "child_process");
}

export function childProcessCalls(mod: ParsedModule): ParsedCall[] {
  const fromImport = importedChildProcess(mod);
  return mod.calls.filter((call) => {
    if (CHILD_PROCESS_CALLEES.has(call.name) && (fromImport || /\bchild_process\b/.test(call.calleeText))) {
      return true;
    }
    return /\bchild_process\.(exec|execSync|spawn|spawnSync|execFile|fork)\b/.test(call.calleeText);
  });
}

export function jwtCalls(mod: ParsedModule): ParsedCall[] {
  return mod.calls.filter((call) => /jwt/i.test(call.calleeText) && (call.name === "decode" || call.name === "verify"));
}

export function outboundHttpCalls(mod: ParsedModule): ParsedCall[] {
  return mod.calls.filter((call) => {
    const name = call.calleeText;
    return (
      call.name === "fetch" ||
      /\baxios\b/.test(name) ||
      name.endsWith(".get") ||
      name.endsWith(".request") ||
      name.endsWith("got")
    );
  });
}

export function redirectCalls(mod: ParsedModule): ParsedCall[] {
  return mod.calls.filter(
    (call) =>
      call.name === "redirect" ||
      call.calleeText.endsWith(".redirect") ||
      call.calleeText.endsWith(".location"),
  );
}

export function sqlCalls(mod: ParsedModule): ParsedCall[] {
  return mod.calls.filter(
    (call) => call.name === "query" || call.name === "execute" || call.name === "raw" || call.calleeText.endsWith(".raw"),
  );
}

export function sendCalls(mod: ParsedModule): ParsedCall[] {
  return mod.calls.filter((call) => call.name === "send" || call.calleeText.endsWith(".send"));
}
