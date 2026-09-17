import type { FindingStatus } from "./enums.js";
import { AppError } from "./errors.js";

/**
 * Existing FindingStatus enum — no parallel state machine.
 * `confirmed` is the live status from feedback; dispose targets match `open`.
 */
export const FINDING_STATUS_TRANSITIONS: Record<FindingStatus, readonly FindingStatus[]> = {
  open: ["open", "false_positive", "remediated", "accepted_risk", "suppressed"],
  confirmed: ["confirmed", "false_positive", "remediated", "accepted_risk", "suppressed"],
  false_positive: ["false_positive", "open"],
  remediated: ["remediated", "open"],
  accepted_risk: ["accepted_risk", "open", "remediated"],
  suppressed: ["suppressed", "open"],
};

export const FINDING_WORKFLOW_AUDIT_ACTIONS = [
  "finding.status_changed",
  "finding.acked",
  "finding.regressed",
] as const;

export function isFindingStatusTransitionAllowed(from: FindingStatus, to: FindingStatus): boolean {
  return (FINDING_STATUS_TRANSITIONS[from] ?? []).includes(to);
}

/** Reason is required when leaving open/confirmed, and when returning to open. */
export function findingStatusReasonRequired(from: FindingStatus, to: FindingStatus): boolean {
  if (from === to) return false;
  if (from === "open" || from === "confirmed") return true;
  if (to === "open") return true;
  return false;
}

export function decideFindingStatusTransition(
  from: FindingStatus,
  to: FindingStatus,
  reason?: string | null,
): { kind: "noop" } | { kind: "apply"; reason: string | null } {
  if (!isFindingStatusTransitionAllowed(from, to)) {
    throw new AppError("unprocessable", "invalid finding status transition", { from, to });
  }
  if (from === to) {
    return { kind: "noop" };
  }
  const trimmed = typeof reason === "string" ? reason.trim() : "";
  if (trimmed.length > 500) {
    throw new AppError("validation_error", "reason must be at most 500 characters");
  }
  if (findingStatusReasonRequired(from, to) && trimmed.length === 0) {
    throw new AppError("validation_error", "reason is required for this status transition");
  }
  return { kind: "apply", reason: trimmed.length > 0 ? trimmed : null };
}

const SNIPPET_META_KEY = /snippet|sourceCode|source_code|sourceText/i;

/** Audit payloads never carry source snippets (including secrets-hardcoded). */
export function sanitizeFindingAuditMetadata(
  metadata: Record<string, unknown> | null | undefined,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(metadata ?? {})) {
    if (SNIPPET_META_KEY.test(key)) continue;
    out[key] = value;
  }
  return out;
}
