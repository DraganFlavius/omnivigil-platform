import { ETHICAL_CONSTRAINTS } from "@omnivigil/core";
import type { ActionableFinding } from "@omnivigil/correlation";
import { executiveSummary } from "./summary.js";
import {
  SARIF_SCHEMA_URI,
  SARIF_VERSION,
  type SarifLevel,
  type SarifLocation,
  type SarifLog,
  type SarifReportingDescriptor,
  type SarifResult,
  type SarifResultKind,
} from "./sarif-types.js";
import type { ReportInput, RenderedReport } from "./types.js";

const DRIVER_NAME = "OmniVigil";
const DRIVER_INFORMATION_URI = "https://omnivigil.example";
const DRIVER_VERSION = "0.1.0";

function sarifLevel(severity: ActionableFinding["severity"]): SarifLevel {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

function githubSecuritySeverity(severity: ActionableFinding["severity"]): string {
  switch (severity) {
    case "critical":
      return "9.0";
    case "high":
      return "7.0";
    case "medium":
      return "4.0";
    case "low":
      return "2.0";
    default:
      return "0.1";
  }
}

function confidenceScoreOf(finding: ActionableFinding): number {
  const raw = finding.evidence.confidenceScore;
  if (typeof raw === "number" && Number.isFinite(raw)) {
    return Math.min(1, Math.max(0, Math.round(raw * 1000) / 1000));
  }
  return Math.min(1, Math.max(0, Math.round((finding.confidence / 100) * 1000) / 1000));
}

function locationOf(finding: ActionableFinding): SarifLocation {
  if (finding.location.kind === "source") {
    return {
      physicalLocation: {
        artifactLocation: { uri: finding.location.filePath.replace(/\\/g, "/") },
        region: {
          startLine: finding.location.startLine,
          endLine: finding.location.endLine,
        },
      },
    };
  }
  const uri = `onchain://${finding.location.chainId}/${finding.location.address.toLowerCase()}`;
  return {
    physicalLocation: {
      artifactLocation: { uri },
    },
  };
}

function locationUri(finding: ActionableFinding): string {
  return locationOf(finding).physicalLocation.artifactLocation.uri;
}

function startLineOf(finding: ActionableFinding): number {
  return finding.location.kind === "source" ? finding.location.startLine : 1;
}

function resultKind(finding: ActionableFinding): SarifResultKind {
  if (finding.falsePositiveProbability > 80) return "review";
  return "fail";
}

function helpUriOf(finding: ActionableFinding): string | undefined {
  const ref = finding.references.find((item) => /^https?:\/\//i.test(item));
  return ref;
}

function fingerprint(finding: ActionableFinding): string {
  return `${finding.detectorId}|${locationUri(finding)}|${startLineOf(finding)}`;
}

function buildRules(findings: ActionableFinding[]): {
  rules: SarifReportingDescriptor[];
  indexById: Map<string, number>;
} {
  const indexById = new Map<string, number>();
  const rules: SarifReportingDescriptor[] = [];
  for (const finding of findings) {
    if (indexById.has(finding.detectorId)) continue;
    indexById.set(finding.detectorId, rules.length);
    const helpUri = helpUriOf(finding);
    rules.push({
      id: finding.detectorId,
      name: finding.detectorId,
      shortDescription: { text: finding.title },
      fullDescription: { text: finding.description },
      ...(helpUri ? { helpUri } : {}),
      defaultConfiguration: { level: sarifLevel(finding.severity) },
      properties: {
        tags: [
          "security",
          finding.engine,
          ...finding.cweIds,
          ...finding.owaspCategories,
        ],
        precision: confidenceScoreOf(finding) >= 0.8 ? "high" : confidenceScoreOf(finding) >= 0.5 ? "medium" : "low",
      },
    });
  }
  return { rules, indexById };
}

function toResult(finding: ActionableFinding, ruleIndex: number): SarifResult {
  const score = confidenceScoreOf(finding);
  const kind = resultKind(finding);
  const level = kind === "review" ? "note" : sarifLevel(finding.severity);
  const fp = fingerprint(finding);
  return {
    ruleId: finding.detectorId,
    ruleIndex,
    level,
    kind,
    message: {
      text: `${finding.title}. ${finding.ownerAction}`,
    },
    locations: [locationOf(finding)],
    fingerprints: { omnivigilFingerprint: fp },
    partialFingerprints: { primaryLocationLineHash: fp },
    properties: {
      tags: ["security", ...finding.cweIds, ...finding.owaspCategories],
      "security-severity": githubSecuritySeverity(finding.severity),
      confidenceScore: score,
      confidence: finding.confidence,
      falsePositiveProbability: finding.falsePositiveProbability,
      priorityScore: finding.priorityScore,
      exploitability: finding.exploitability,
      impactScore: finding.impactScore,
      assetCriticality: finding.assetCriticality,
      assetName: finding.assetName,
      assetType: finding.assetType,
      ethical: { ...ETHICAL_CONSTRAINTS },
    },
  };
}

/**
 * Strict SARIF 2.1.0 log for GitHub Advanced Security and other enterprise ingestors.
 */
export function buildSarifLog(input: ReportInput): SarifLog {
  const { rules, indexById } = buildRules(input.findings);
  const results = input.findings.map((finding) => {
    const ruleIndex = indexById.get(finding.detectorId);
    if (ruleIndex === undefined) {
      throw new Error(`SARIF mapper missing rule for detector ${finding.detectorId}`);
    }
    return toResult(finding, ruleIndex);
  });
  return {
    $schema: SARIF_SCHEMA_URI,
    version: SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: DRIVER_NAME,
            version: DRIVER_VERSION,
            semanticVersion: DRIVER_VERSION,
            informationUri: DRIVER_INFORMATION_URI,
            rules,
          },
        },
        results,
        columnKind: "utf16CodeUnits",
        ...(input.scanId
          ? { automationDetails: { id: `omnivigil/scan/${input.scanId}` } }
          : {}),
        invocations: [
          {
            executionSuccessful: true,
            endTimeUtc: input.generatedAt.toISOString(),
          },
        ],
      },
    ],
  };
}

export function renderSarif(input: ReportInput): RenderedReport {
  const log = buildSarifLog(input);
  return {
    format: "sarif",
    title: input.title,
    summary: executiveSummary(input),
    body: JSON.stringify(log, null, 2),
    contentType: "application/sarif+json",
  };
}
