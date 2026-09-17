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

export function isProcessEnvPreview(text: string): boolean {
  return /\bprocess\.env\b/.test(text);
}

export function isIdentifierPreview(text: string): boolean {
  return /^[A-Za-z_$][\w$]*$/.test(text.trim());
}

function quotedLiteralContent(preview: string): string | undefined {
  const t = preview.trim();
  const m = t.match(/^(['"])([\s\S]*)\1$/);
  if (m) return m[2];
  if (/^`[^`$]*`$/.test(t)) return t.slice(1, -1);
  return undefined;
}

const SECRET_NAME_RE = /(secret|token|password|passwd|api[_-]?key|(^|[^A-Za-z])key([^A-Za-z]|$))/i;

export function looksCloudKeyLiteral(content: string): boolean {
  return /AKIA[0-9A-Z]{16}/.test(content) || /-----BEGIN (RSA |EC )?PRIVATE KEY-----/.test(content);
}

export function looksHighEntropySecretLiteral(content: string): boolean {
  if (content.length < 40) return false;
  if (/^[0-9a-fA-F]{40,}$/.test(content)) return true;
  return /^[A-Za-z0-9+/]+=*$/.test(content) && /[A-Za-z]/.test(content) && /[0-9]/.test(content);
}

/** Name is not a credential. process.env is not a credential. Literals with key shape are. */
export function assignmentLooksHardcodedSecret(
  asg: { target: string; valuePreview?: string },
  parser: ParsedModule["parser"],
): boolean {
  const value = asg.valuePreview ?? "";
  if (isProcessEnvPreview(value)) return false;
  if (isIdentifierPreview(value)) return false;
  const content = quotedLiteralContent(value);
  if (content !== undefined) {
    if (looksCloudKeyLiteral(content)) return true;
    if (SECRET_NAME_RE.test(asg.target) && looksHighEntropySecretLiteral(content)) return true;
    if (parser !== "ts-ast" && /api[_-]?secret|jwt[_-]?secret|password/i.test(asg.target) && content.length >= 8) {
      return true;
    }
    return false;
  }
  if (parser === "ts-ast") return false;
  if (looksCloudKeyLiteral(value)) return true;
  return /api[_-]?secret|jwt[_-]?secret|password\s*[:=]\s*['"][^'"]{8,}/i.test(`${asg.target}=${value}`);
}

export function execCommandIsDynamic(call: ParsedCall, parser: ParsedModule["parser"]): boolean {
  const execLike = call.name === "exec" || call.name === "execSync";
  if (parser === "ts-ast" && execLike) {
    if (!call.firstArg) return false;
    return call.firstArgLiteral !== true;
  }
  const args = `${call.firstArg ?? ""} ${call.argsPreview}`;
  return looksTainted(args) || /\$\{|\+/.test(args);
}
