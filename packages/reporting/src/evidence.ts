import { createHash } from "node:crypto";
import {
  canonicalJson,
  DETECTOR_VERSION,
  fingerprintFromFindingParts,
  type FindingLocation,
  type FindingStatus,
} from "@omnivigil/core";
import type { ActionableFinding } from "@omnivigil/correlation";
import { executiveSummary } from "./summary.js";
import type { ReportInput, RenderedReport } from "./types.js";

const SECRETS_DETECTOR = "secrets-hardcoded";

export interface EvidenceFinding {
  fingerprint: string;
  detectorId: string;
  detectorVersion: string;
  parser: string;
  severity: ActionableFinding["severity"];
  confidence: number;
  status: FindingStatus;
  location: FindingLocation;
  firstSeenScanId: string | null;
  lastSeenScanId: string | null;
  consensusCount: number;
}

export function parserOf(finding: ActionableFinding): string {
  if (typeof finding.parser === "string" && finding.parser.length > 0) return finding.parser;
  const raw = finding.evidence.parser;
  if (typeof raw === "string" && raw.length > 0) return raw;
  return "unknown";
}

export function detectorVersionOf(finding: ActionableFinding): string {
  if (typeof finding.detectorVersion === "string" && finding.detectorVersion.length > 0) {
    return finding.detectorVersion;
  }
  return DETECTOR_VERSION;
}

export function omnivigilFingerprint(finding: ActionableFinding): string {
  if (typeof finding.fingerprint === "string" && finding.fingerprint.length > 0) {
    return finding.fingerprint;
  }
  return fingerprintFromFindingParts({
    detectorId: finding.detectorId,
    location: finding.location,
    assetId: finding.assetId,
    chainId: finding.location.kind === "contract" ? finding.location.chainId : null,
    address: finding.location.kind === "contract" ? finding.location.address : null,
    selector: finding.location.kind === "contract" ? finding.location.functionSelector : null,
  });
}

function citationLocation(finding: ActionableFinding): FindingLocation {
  const location = finding.location;
  if (location.kind === "source") {
    return {
      kind: "source",
      filePath: location.filePath,
      startLine: location.startLine,
      endLine: location.endLine,
    };
  }
  return {
    kind: "contract",
    chainId: location.chainId,
    address: location.address,
    ...(location.functionSelector ? { functionSelector: location.functionSelector } : {}),
  };
}

export function citationFindings(input: ReportInput): EvidenceFinding[] {
  return input.findings.map((finding) => ({
    fingerprint: omnivigilFingerprint(finding),
    detectorId: finding.detectorId,
    detectorVersion: detectorVersionOf(finding),
    parser: parserOf(finding),
    severity: finding.severity,
    confidence: finding.confidence,
    status: finding.status ?? "open",
    location: citationLocation(finding),
    firstSeenScanId: finding.firstSeenScanId ?? finding.scanId ?? input.scanId ?? null,
    lastSeenScanId: finding.lastSeenScanId ?? finding.scanId ?? input.scanId ?? null,
    consensusCount: finding.consensusCount ?? 1,
  }));
}

export function evidenceFindingsSha256(findings: EvidenceFinding[]): string {
  return createHash("sha256").update(canonicalJson(findings), "utf8").digest("hex");
}

export function renderEvidencePack(
  input: ReportInput,
  format: "json" | "evidence_json" = "evidence_json",
): RenderedReport {
  const findings = citationFindings(input).map((row) => {
    if (row.detectorId !== SECRETS_DETECTOR) return row;
    const copy = { ...row } as EvidenceFinding & { snippet?: unknown };
    delete copy.snippet;
    return copy;
  });
  const payload = {
    tenantId: input.tenantId ?? null,
    projectId: input.projectId ?? null,
    scanId: input.scanId ?? null,
    generatedAt: input.generatedAt.toISOString(),
    findings,
    sha256: evidenceFindingsSha256(findings),
  };
  return {
    format,
    title: input.title,
    summary: executiveSummary(input),
    body: JSON.stringify(payload, null, 2),
    contentType: "application/json",
  };
}
