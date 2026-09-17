/**
 * SARIF v2.1.0 subset used by OmniVigil for GitHub Advanced Security and other
 * enterprise consumers. Fields follow OASIS SARIF 2.1.0; we never embed exploit payloads.
 *
 * @see https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html
 */

export const SARIF_VERSION = "2.1.0" as const;

export const SARIF_SCHEMA_URI =
  "https://json.schemastore.org/sarif-2.1.0.json" as const;

export type SarifLevel = "none" | "note" | "warning" | "error";

export type SarifResultKind = "fail" | "pass" | "review" | "open" | "notApplicable";

export interface SarifMessage {
  text: string;
  markdown?: string;
}

export interface SarifArtifactLocation {
  uri: string;
  uriBaseId?: string;
}

export interface SarifRegion {
  startLine?: number;
  endLine?: number;
  startColumn?: number;
  endColumn?: number;
}

export interface SarifPhysicalLocation {
  artifactLocation: SarifArtifactLocation;
  region?: SarifRegion;
}

export interface SarifLocation {
  physicalLocation: SarifPhysicalLocation;
}

export interface SarifReportingDescriptor {
  id: string;
  name?: string;
  shortDescription?: SarifMessage;
  fullDescription?: SarifMessage;
  helpUri?: string;
  defaultConfiguration?: { level: SarifLevel };
  properties?: Record<string, unknown>;
}

export interface SarifToolDriver {
  name: string;
  version?: string;
  semanticVersion?: string;
  informationUri?: string;
  rules: SarifReportingDescriptor[];
}

export interface SarifResult {
  ruleId: string;
  ruleIndex: number;
  level: SarifLevel;
  kind: SarifResultKind;
  message: SarifMessage;
  locations: SarifLocation[];
  fingerprints?: Record<string, string>;
  partialFingerprints?: Record<string, string>;
  properties: Record<string, unknown>;
}

export interface SarifRun {
  tool: { driver: SarifToolDriver };
  results: SarifResult[];
  columnKind: "utf16CodeUnits";
  automationDetails?: { id: string; guid?: string };
  invocations?: Array<{
    executionSuccessful: boolean;
    endTimeUtc?: string;
  }>;
}

export interface SarifLog {
  $schema: typeof SARIF_SCHEMA_URI;
  version: typeof SARIF_VERSION;
  runs: [SarifRun, ...SarifRun[]];
}
