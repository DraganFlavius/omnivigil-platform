import { AppError } from "./errors.js";

export const AUDIT_EXPORT_DEFAULT_DAYS = 30;
export const AUDIT_EXPORT_MAX_DAYS = 90;
export const AUDIT_EXPORT_PAGE_SIZE = 200;

const MS_PER_DAY = 86_400_000;
const BANNED_META_KEY = /secret|token|pepper|signature/i;
const SNIPPET_META_KEY = /snippet|sourceCode|source_code|sourceText/i;
/** Public ingest prefix is 16 chars (`ovk_` + 12). Longer `ovk_` values are live secrets. */
const LIVE_OVK = /^ovk_[A-Za-z0-9_-]{17,}$/;

export function resolveAuditExportWindow(
  fromRaw: string | undefined,
  toRaw: string | undefined,
  now = new Date(),
): { from: Date; to: Date } {
  const to = toRaw ? parseIso(toRaw, "to") : now;
  const from = fromRaw ? parseIso(fromRaw, "from") : new Date(to.getTime() - AUDIT_EXPORT_DEFAULT_DAYS * MS_PER_DAY);
  if (from.getTime() > to.getTime()) {
    throw new AppError("unprocessable", "audit export from must be before to");
  }
  if (to.getTime() - from.getTime() > AUDIT_EXPORT_MAX_DAYS * MS_PER_DAY) {
    throw new AppError("unprocessable", "audit export window exceeds 90 days");
  }
  return { from, to };
}

function parseIso(value: string, field: "from" | "to"): Date {
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) {
    throw new AppError("validation_error", `invalid ${field} timestamp`);
  }
  return new Date(ms);
}

export function canonicalJson(value: unknown): string {
  if (value === null) return "null";
  if (value instanceof Date) return JSON.stringify(value.toISOString());
  const t = typeof value;
  if (t === "number" || t === "boolean" || t === "string") return JSON.stringify(value);
  if (t === "bigint") return JSON.stringify(String(value));
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (t === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((key) => obj[key] !== undefined)
      .sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(obj[key])}`).join(",")}}`;
  }
  return "null";
}

export function sanitizeAuditMetadata(
  metadata: Record<string, unknown> | null | undefined,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(metadata ?? {})) {
    if (BANNED_META_KEY.test(key) || SNIPPET_META_KEY.test(key)) continue;
    const cleaned = sanitizeAuditValue(value);
    if (cleaned === undefined) continue;
    out[key] = cleaned;
  }
  return out;
}

function sanitizeAuditValue(value: unknown): unknown {
  if (typeof value === "string") {
    if (LIVE_OVK.test(value)) return undefined;
    return value;
  }
  if (value === null || typeof value !== "object") return value;
  if (value instanceof Date) return value.toISOString();
  if (Array.isArray(value)) {
    return value.map(sanitizeAuditValue).filter((item) => item !== undefined);
  }
  return sanitizeAuditMetadata(value as Record<string, unknown>);
}

export function looksLikeLiveIngestSecret(value: unknown): boolean {
  return typeof value === "string" && LIVE_OVK.test(value);
}
