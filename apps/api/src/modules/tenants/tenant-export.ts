import { createHash } from "node:crypto";
import { AppError, canonicalJson, resolveAuditExportWindow } from "@omnivigil/core";

export const TENANT_EXPORT_FINDING_CAP = 10_000;
export const TENANT_EXPORT_MAX_BYTES = 10 * 1024 * 1024;

const ASSET_SECRET_KEY = /rpc|secret|token|pepper|password|credential|api[_-]?key|authorization/i;

export function sanitizeAssetConfigForExport(config: unknown): Record<string, unknown> {
  if (!config || typeof config !== "object" || Array.isArray(config)) return {};
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(config as Record<string, unknown>)) {
    if (ASSET_SECRET_KEY.test(key)) continue;
    if (key === "sources") {
      if (Array.isArray(value)) {
        out.sourcePaths = value
          .map((row) => (row && typeof row === "object" ? (row as { path?: unknown }).path : null))
          .filter((path): path is string => typeof path === "string");
      } else if (value && typeof value === "object") {
        out.sourcePaths = Object.keys(value as object);
      }
      continue;
    }
    out[key] = value;
  }
  return out;
}

export function exportFindingRow(row: {
  id: string;
  fingerprint: string;
  detectorId: string;
  detectorVersion: string;
  status: string;
  severity: string;
  title: string;
  location: unknown;
}): Record<string, unknown> {
  return {
    id: row.id,
    fingerprint: row.fingerprint,
    detectorId: row.detectorId,
    detectorVersion: row.detectorVersion,
    status: row.status,
    severity: row.severity,
    title: row.title,
    location: row.location,
  };
}

export function assertExportPayloadSize(payload: unknown): void {
  const bytes = Buffer.byteLength(JSON.stringify(payload), "utf8");
  if (bytes > TENANT_EXPORT_MAX_BYTES) {
    throw new AppError("payload_too_large", "tenant export exceeds 10MB", { bytes });
  }
}

export function checksumAuditPage(items: unknown[]): string {
  return createHash("sha256").update(canonicalJson(items), "utf8").digest("hex");
}

export function defaultAuditExportWindow(now = new Date()): { from: Date; to: Date } {
  return resolveAuditExportWindow(undefined, undefined, now);
}
