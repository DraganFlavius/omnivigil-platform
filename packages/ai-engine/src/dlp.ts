const REDACT_SECRET = "[REDACTED_SECRET]";
const REDACT_PII = "[REDACTED_PII]";
const REDACT_KEY = "[REDACTED_KEY]";

type Rule = { re: RegExp; replacement: string | ((matched: string) => string) };

const RULES: Rule[] = [
  { re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, replacement: REDACT_KEY },
  { re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, replacement: REDACT_SECRET },
  { re: /\bAKIA[0-9A-Z]{16}\b/g, replacement: REDACT_SECRET },
  { re: /\bASIA[0-9A-Z]{16}\b/g, replacement: REDACT_SECRET },
  { re: /\b(?:aws)?_?secret_?access_?key["'\s:=]+[A-Za-z0-9/+=]{30,}\b/gi, replacement: REDACT_SECRET },
  { re: /\bBearer\s+[A-Za-z0-9._\-+=/]{12,}\b/gi, replacement: `Bearer ${REDACT_SECRET}` },
  { re: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, replacement: REDACT_SECRET },
  { re: /\bsk-(?:live|test)?[-_]?[A-Za-z0-9]{16,}\b/g, replacement: REDACT_SECRET },
  { re: /\b(xox[baprs]-)[A-Za-z0-9-]{10,}\b/g, replacement: REDACT_SECRET },
  { re: /\b0x[a-fA-F0-9]{64}\b/g, replacement: REDACT_KEY },
  {
    re: /\b(?:postgres|postgresql|mysql|mongodb|redis|amqp|https?):\/\/[^/\s:]+:[^@\s]+@/gi,
    replacement: (matched) => matched.replace(/:([^@]+)@/, `:${REDACT_SECRET}@`),
  },
  {
    re: /\b(api[_-]?key|auth[_-]?token|password|passwd|secret)["'\s:=]+[^\s"'\\]{8,}/gi,
    replacement: `$1=${REDACT_SECRET}`,
  },
  { re: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi, replacement: REDACT_PII },
  { re: /\b(?:\d{3}-\d{2}-\d{4})\b/g, replacement: REDACT_PII },
  { re: /\b\d{4}(?:[ -]?\d{4}){3}\b/g, replacement: REDACT_PII },
];

export interface DlpResult {
  text: string;
  redactions: number;
}

export function scrubText(input: string): DlpResult {
  let text = input;
  let redactions = 0;
  for (const rule of RULES) {
    const next = text.replace(rule.re, (matched) => {
      redactions += 1;
      return typeof rule.replacement === "function" ? rule.replacement(matched) : rule.replacement;
    });
    text = next;
  }
  return { text, redactions };
}

export function scrubUnknown(value: unknown): unknown {
  if (typeof value === "string") return scrubText(value).text;
  if (Array.isArray(value)) return value.map(scrubUnknown);
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
      out[key] = scrubUnknown(child);
    }
    return out;
  }
  return value;
}

export function scrubSources(sources: Record<string, string> | undefined): {
  sources: Record<string, string>;
  redactions: number;
} {
  const out: Record<string, string> = {};
  let redactions = 0;
  if (!sources) return { sources: out, redactions };
  for (const [path, content] of Object.entries(sources)) {
    const result = scrubText(content);
    out[path] = result.text;
    redactions += result.redactions;
  }
  return { sources: out, redactions };
}
