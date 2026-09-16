import { createHash, createHmac } from "node:crypto";
import type { ComplianceFramework, ComplianceMapping } from "@omnivigil/core";
import type { ActionableFinding, CorrelatedAttackPath } from "@omnivigil/correlation";
import { compileReport } from "@omnivigil/reporting";
import { mapFinding, mappingMatrix } from "./mapper.js";
import { buildZip } from "./zip.js";

export interface EvidenceInput {
  tenantName: string;
  projectName: string;
  generatedAt: Date;
  findings: ActionableFinding[];
  attackPaths: CorrelatedAttackPath[];
  auditLog: Array<{ action: string; entityType: string; createdAt: string; metadata?: Record<string, unknown> }>;
  frameworks?: ComplianceFramework[];
  hmacKey: string;
}

export interface EvidencePackBytes {
  zip: Buffer;
  sha256: string;
  hmacSha256: string;
  mappings: ComplianceMapping[][];
}

function mapped(findings: ActionableFinding[]): Array<ActionableFinding & { complianceMappings: ComplianceMapping[] }> {
  return findings.map((f) => ({ ...f, complianceMappings: mapFinding(f) }));
}

function sanitizeFinding(finding: ActionableFinding & { complianceMappings: ComplianceMapping[] }) {
  const { evidence: _drop, ...rest } = finding;
  return {
    ...rest,
    evidence: { detectorId: finding.detectorId, engines: finding.engines, ethical: finding.evidence.ethical ?? null },
  };
}

export function buildEvidencePack(input: EvidenceInput): EvidencePackBytes {
  const findings = mapped(input.findings);
  const frameworks = input.frameworks ?? (["soc2", "iso27001", "asvs", "mica"] as ComplianceFramework[]);
  const report = compileReport(
    {
      title: `OmniVigil evidence — ${input.projectName}`,
      tenantName: input.tenantName,
      projectName: input.projectName,
      generatedAt: input.generatedAt,
      findings,
      clusters: [],
      attackPaths: input.attackPaths,
      timeline: [],
    },
    "pdf",
  );
  const jsonReport = compileReport(
    {
      title: `OmniVigil evidence — ${input.projectName}`,
      tenantName: input.tenantName,
      projectName: input.projectName,
      generatedAt: input.generatedAt,
      findings,
      clusters: [],
      attackPaths: input.attackPaths,
      timeline: [],
    },
    "json",
  );
  const matrix = mappingMatrix(findings.filter((f) => f.complianceMappings.some((m) => frameworks.includes(m.framework))));
  const manifest = {
    product: "OmniVigil",
    ownerOnly: true,
    generateExploits: false,
    tenantName: input.tenantName,
    projectName: input.projectName,
    generatedAt: input.generatedAt.toISOString(),
    frameworks,
    findingCount: findings.length,
    note: "This pack is for the asset owner and appointed auditors. It does not contain exploit payloads.",
  };
  const findingsJson = JSON.stringify(findings.map(sanitizeFinding), null, 2);
  const auditJson = JSON.stringify(input.auditLog, null, 2);
  const unsigned = Buffer.concat([
    Buffer.from(JSON.stringify(manifest)),
    Buffer.from(findingsJson),
    Buffer.from(matrix),
    Buffer.from(auditJson),
  ]);
  const sha256 = createHash("sha256").update(unsigned).digest("hex");
  const hmacSha256 = createHmac("sha256", input.hmacKey).update(unsigned).digest("hex");
  const signature = JSON.stringify({ alg: "HS256", sha256, hmacSha256, signedAt: input.generatedAt.toISOString() }, null, 2);
  const pdfBytes = Buffer.from(report.body, "base64");
  const zip = buildZip([
    { name: "manifest.json", data: Buffer.from(JSON.stringify(manifest, null, 2)) },
    { name: "findings.json", data: Buffer.from(findingsJson) },
    { name: "mapping-matrix.csv", data: Buffer.from(matrix) },
    { name: "report.json", data: Buffer.from(jsonReport.body) },
    { name: "report.pdf", data: pdfBytes },
    { name: "audit-log.json", data: Buffer.from(auditJson) },
    { name: "SIGNATURE.json", data: Buffer.from(signature) },
  ]);
  return { zip, sha256, hmacSha256, mappings: findings.map((f) => f.complianceMappings) };
}
