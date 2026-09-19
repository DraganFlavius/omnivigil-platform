import { AppError, isAppError } from "@omnivigil/core";

/** Stable operator-facing scan failure codes (persisted on Scan.errorCode). */
export const SCAN_OPERATOR_CODES = [
  "scan_timeout",
  "scan_child_exit",
  "scan_invalid_output",
  "scan_no_sources",
  "scan_ownership",
  "scan_quota",
  "scan_worker_dead",
  "scan_internal",
] as const;

export type ScanOperatorCode = (typeof SCAN_OPERATOR_CODES)[number];

export const SCAN_ERROR_MESSAGE_MAX = 200;

const OPERATOR_COPY: Record<ScanOperatorCode, string> = {
  scan_timeout: "Scan timed out waiting for the engine child.",
  scan_child_exit: "Engine child exited with a non-zero status.",
  scan_invalid_output: "Engine child produced invalid or missing output.",
  scan_no_sources: "Asset has no sources to scan.",
  scan_ownership: "Asset ownership is not verified.",
  scan_quota: "Pilot scan quota exceeded for this tenant.",
  scan_worker_dead: "Worker stopped while the scan was in flight.",
  scan_internal: "Scan failed due to an internal error.",
};

export function sanitizeOperatorMessage(raw: string, max = SCAN_ERROR_MESSAGE_MAX): string {
  let msg = String(raw ?? "").split(/\r?\n/)[0] ?? "";
  msg = msg.replace(/[A-Za-z]:\\[^\s"']+/g, "[path]");
  msg = msg.replace(/\/(?:Users|home|tmp|var|private)\/[^\s"']+/g, "[path]");
  msg = msg.replace(/\bBearer\s+\S+/gi, "[redacted]");
  msg = msg.replace(
    /\b(?:password|secret|token|api[_-]?key|pepper|jwt)\b\s*[:=]\s*\S+/gi,
    "[redacted]",
  );
  msg = msg.replace(/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g, "[redacted]");
  msg = msg.replace(/AKIA[0-9A-Z]{16}/g, "[redacted]");
  msg = msg.trim();
  if (msg.length > max) msg = msg.slice(0, max);
  return msg;
}

function codeFromDetails(error: AppError): ScanOperatorCode | null {
  const details = error.details;
  if (!details || typeof details !== "object") return null;
  const code = (details as { scanErrorCode?: unknown }).scanErrorCode;
  if (typeof code === "string" && (SCAN_OPERATOR_CODES as readonly string[]).includes(code)) {
    return code as ScanOperatorCode;
  }
  return null;
}

/**
 * Map worker/child/import/enqueue failures onto one operator code + short message.
 * Prefer details.scanErrorCode when present; never return stacks or secrets.
 */
export function classifyScanFailure(error: unknown): {
  errorCode: ScanOperatorCode;
  errorMessage: string;
} {
  if (isAppError(error)) {
    const fromDetails = codeFromDetails(error);
    if (fromDetails) {
      return {
        errorCode: fromDetails,
        errorMessage: sanitizeOperatorMessage(OPERATOR_COPY[fromDetails] || error.message),
      };
    }
    if (error.code === "scan_quota") {
      return {
        errorCode: "scan_quota",
        errorMessage: sanitizeOperatorMessage(OPERATOR_COPY.scan_quota),
      };
    }
    const hay = error.message.toLowerCase();
    if (hay.includes("ownership")) {
      return {
        errorCode: "scan_ownership",
        errorMessage: sanitizeOperatorMessage(OPERATOR_COPY.scan_ownership),
      };
    }
    if (hay.includes("timed out") || hay.includes("timeout")) {
      return {
        errorCode: "scan_timeout",
        errorMessage: sanitizeOperatorMessage(OPERATOR_COPY.scan_timeout),
      };
    }
    if (hay.includes("exited") || hay.includes("spawn failed")) {
      return {
        errorCode: "scan_child_exit",
        errorMessage: sanitizeOperatorMessage(OPERATOR_COPY.scan_child_exit),
      };
    }
    if (
      hay.includes("findings json") ||
      hay.includes("no findings file") ||
      hay.includes("findings file exceeds")
    ) {
      return {
        errorCode: "scan_invalid_output",
        errorMessage: sanitizeOperatorMessage(OPERATOR_COPY.scan_invalid_output),
      };
    }
    if (hay.includes("no sources") || hay.includes("needs sources") || hay.includes("scan_no_sources")) {
      return {
        errorCode: "scan_no_sources",
        errorMessage: sanitizeOperatorMessage(OPERATOR_COPY.scan_no_sources),
      };
    }
    if (hay.includes("worker") && (hay.includes("dead") || hay.includes("not running"))) {
      return {
        errorCode: "scan_worker_dead",
        errorMessage: sanitizeOperatorMessage(OPERATOR_COPY.scan_worker_dead),
      };
    }
  }

  const raw = error instanceof Error ? error.message : String(error);
  return {
    errorCode: "scan_internal",
    errorMessage: sanitizeOperatorMessage(OPERATOR_COPY.scan_internal || raw),
  };
}

export function scanNoSourcesError(): AppError {
  return new AppError("unprocessable", OPERATOR_COPY.scan_no_sources, {
    scanErrorCode: "scan_no_sources",
  });
}

export function assetHasScanSources(config: unknown): boolean {
  if (!config || typeof config !== "object") return false;
  const sources = (config as { sources?: unknown }).sources;
  if (!sources) return false;
  if (Array.isArray(sources)) return sources.length > 0;
  if (typeof sources === "object") return Object.keys(sources as object).length > 0;
  return false;
}
