import { hasPermission, type Permission, type UserRole } from "@omnivigil/core";
import { ApiError } from "./api";

export const OPERATOR_TAGLINE =
  "Vulnerability intelligence for the asset owner — and no one else.";

export function truncFingerprint(value: string, keep = 12): string {
  if (value.length <= keep) return value;
  return `${value.slice(0, keep)}…`;
}

export function findingParser(finding: { engine?: string; evidence?: Record<string, unknown> | null }): string {
  const evidence = finding.evidence ?? {};
  return typeof evidence.parser === "string" && evidence.parser.trim()
    ? evidence.parser
    : (finding.engine ?? "—");
}

export function can(role: UserRole | undefined, permission: Permission): boolean {
  if (!role) return false;
  return hasPermission(role, permission);
}

export function operatorError(err: unknown, fallback: string): string {
  if (err instanceof ApiError && err.status === 403) {
    if (err.code === "demo_disabled") return err.message;
    if (/ownership/i.test(err.message)) return err.message;
    return "403 — you do not have permission for this action.";
  }
  if (err instanceof ApiError && err.status === 401) {
    return "Sign in required.";
  }
  if (err instanceof ApiError) return err.message;
  if (err instanceof Error) return err.message;
  return fallback;
}

export function webhookSecret(): string {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  return `whsec_${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}
