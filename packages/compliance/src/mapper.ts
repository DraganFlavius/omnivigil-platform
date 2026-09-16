import type { ComplianceMapping, Severity } from "@omnivigil/core";
import { ASVS, ISO27001, MICA, SOC2, mapping } from "./controls.js";

export interface MappableFinding {
  detectorId: string;
  title: string;
  severity: Severity;
  cweIds: string[];
  swcIds: string[];
  owaspCategories: string[];
  assetType: string;
}

const ALWAYS: ComplianceMapping[] = [
  mapping(SOC2.CC7_1, "Vulnerability intelligence is a detective control under SOC 2 monitoring."),
  mapping(ISO27001.A8_8, "ISO/IEC 27001:2022 requires management of technical vulnerabilities."),
  mapping(ISO27001.A5_7, "Findings are threat-intelligence inputs for Annex A.5.7."),
];

function byDetector(detectorId: string, assetType: string): ComplianceMapping[] {
  const id = detectorId.toLowerCase();
  const web3 = assetType === "contract" || /reentrancy|oracle|flash|rug|proxy|upgrade/.test(id);
  const out: ComplianceMapping[] = [];

  if (/reentrancy|unchecked-call|delegatecall|selfdestruct/.test(id)) {
    out.push(
      mapping(ASVS.V1, "Smart-contract control-flow integrity is an architecture requirement."),
      mapping(ASVS.V11, "Reentrancy and unexpected callbacks are business-logic flaws."),
      mapping(MICA.ART70, "ICT systems of CASPs must prevent loss of crypto-assets via unsafe contract interaction."),
      mapping(MICA.ART67, "Safekeeping fails if a contract can be drained through reentrancy or delegatecall."),
      mapping(SOC2.PI1_1, "Processing integrity is lost if state updates can be interleaved by an attacker."),
      mapping(ISO27001.A8_28, "Secure coding (checks-effects-interactions) was not applied."),
    );
  }
  if (/access-control|tx-origin|missing-auth|idor|privilege|jwt|session|csrf/.test(id)) {
    out.push(
      mapping(SOC2.CC6_1, "Logical access control is incomplete."),
      mapping(ISO27001.A5_15, "Access control policy is not enforced in the asset."),
      mapping(ASVS.V2, "Authentication controls (JWT/session) are deficient."),
      mapping(ASVS.V3, "Session management issues map to ASVS V3."),
      mapping(ASVS.V4, "Broken access control / IDOR maps to ASVS V4."),
    );
    if (web3) {
      out.push(
        mapping(MICA.ART67, "Privileged mint/upgrade/withdraw functions threaten client asset safekeeping."),
        mapping(MICA.TITLE_III, "Token issuance controls (mint, tax, blacklist) must match the white-paper claims."),
      );
    }
  }
  if (/ssrf|open-redirect|xss|injection|command-injection|deserialization/.test(id)) {
    out.push(
      mapping(SOC2.CC6_6, "External threat surface (SSRF/XSS/injection) is unmitigated."),
      mapping(ASVS.V5, "Input validation and output encoding are incomplete."),
      mapping(ASVS.V10, "Injection and deserialization are malicious-code vectors."),
      mapping(ISO27001.A8_26, "Application security requirements are not met."),
    );
  }
  if (/ssrf/.test(id)) {
    out.push(mapping(ASVS.V12, "SSRF is an ASVS files-and-resources / server-side request issue."));
  }
  if (/jwt|crypto|precision/.test(id)) {
    out.push(mapping(ASVS.V6, "Cryptographic implementation or token handling is weak."), mapping(ISO27001.A8_24, "Cryptography is not used in line with policy."));
  }
  if (/sca-|license|iac-|dockerfile|kube|terraform/.test(id)) {
    out.push(
      mapping(SOC2.CC8_1, "Change and component management includes third-party libraries and IaC."),
      mapping(ISO27001.A8_9, "Configuration management drift or insecure defaults."),
      mapping(ASVS.V14, "Build and configuration ASVS V14."),
    );
  }
  if (/api-|graphql|mass-assignment|rate-limit/.test(id)) {
    out.push(mapping(ASVS.V13, "API and web-service ASVS V13."), mapping(SOC2.CC6_7, "API responses may leak or mutate sensitive data."));
  }
  if (/oracle|flash-loan|donation|rug-pull|centralization/.test(id)) {
    out.push(
      mapping(MICA.ART76, "Unfair or manipulable pricing harms exchange integrity."),
      mapping(MICA.ART92, "Oracle/flash-loan and rug-pull patterns are market-abuse and client-harm vectors."),
      mapping(MICA.ART14, "Token economics that can be silently changed contradict ongoing disclosure."),
      mapping(SOC2.C1_1, "Confidentiality and integrity of financial information is at risk."),
    );
  }
  if (/upgrade|proxy/.test(id)) {
    out.push(
      mapping(MICA.ART66, "Upgradeable contracts are operational functions that require governance."),
      mapping(ISO27001.A8_32, "Unauthorized initialize/upgrade is a change-management failure."),
      mapping(SOC2.CC8_1, "Implementation upgrades must be authorized and tracked."),
    );
  }
  if (/dast|iast/.test(id)) {
    out.push(mapping(SOC2.CC7_2, "Runtime detection coverage is incomplete."), mapping(ASVS.V1, "Threat-model coverage gap."));
  }
  if (web3 && out.every((m) => m.framework !== "mica")) {
    out.push(mapping(MICA.ART70, "Smart-contract weakness is an ICT security defect under MiCA Art. 70."));
  }
  return out;
}

function byCwe(cweIds: string[]): ComplianceMapping[] {
  const out: ComplianceMapping[] = [];
  const set = new Set(cweIds);
  if (set.has("CWE-284") || set.has("CWE-269") || set.has("CWE-285") || set.has("CWE-639")) {
    out.push(mapping(ASVS.V4, "CWE access-control class maps to ASVS V4."), mapping(SOC2.CC6_1, "CWE access-control class maps to SOC 2 CC6.1."));
  }
  if (set.has("CWE-79") || set.has("CWE-89") || set.has("CWE-78") || set.has("CWE-918")) {
    out.push(mapping(ASVS.V5, "Injection/XSS/SSRF CWEs map to ASVS V5."));
  }
  if (set.has("CWE-841") || set.has("CWE-662")) {
    out.push(mapping(ASVS.V11, "CWE-841 improper enforcement of behavioral workflow maps to ASVS V11."));
  }
  return out;
}

export function mapFinding(finding: MappableFinding): ComplianceMapping[] {
  const merged = new Map<string, ComplianceMapping>();
  for (const item of [...ALWAYS, ...byDetector(finding.detectorId, finding.assetType), ...byCwe(finding.cweIds)]) {
    merged.set(`${item.framework}:${item.controlId}`, item);
  }
  return [...merged.values()];
}

export function mapFindings<T extends MappableFinding>(findings: T[]): Array<T & { complianceMappings: ComplianceMapping[] }> {
  return findings.map((finding) => ({ ...finding, complianceMappings: mapFinding(finding) }));
}

export function mappingMatrix(findings: Array<MappableFinding & { complianceMappings?: ComplianceMapping[] }>): string {
  const header = "finding,detector,severity,framework,control_id,control_title,rationale";
  const rows = [header];
  for (const finding of findings) {
    const maps = finding.complianceMappings ?? mapFinding(finding);
    for (const m of maps) {
      rows.push(
        [csv(finding.title), csv(finding.detectorId), finding.severity, m.framework, csv(m.controlId), csv(m.controlTitle), csv(m.rationale)].join(","),
      );
    }
  }
  return rows.join("\n");
}

function csv(value: string): string {
  const escaped = value.replace(/"/g, '""');
  return /[",\n]/.test(escaped) ? `"${escaped}"` : escaped;
}
