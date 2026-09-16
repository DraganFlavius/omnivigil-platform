import { executiveSummary } from "./summary.js";
import type { ReportInput, RenderedReport } from "./types.js";

function sarifLevel(severity: string): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

export function renderSarif(input: ReportInput): RenderedReport {
  const results = input.findings.map((f) => {
    const loc =
      f.location.kind === "source"
        ? {
            physicalLocation: {
              artifactLocation: { uri: f.location.filePath },
              region: { startLine: f.location.startLine, endLine: f.location.endLine },
            },
          }
        : {
            physicalLocation: {
              artifactLocation: { uri: `onchain://${f.location.chainId}/${f.location.address}` },
            },
          };
    return {
      ruleId: f.detectorId,
      level: sarifLevel(f.severity),
      message: { text: `${f.title}. ${f.ownerAction}` },
      locations: [loc],
      properties: {
        priorityScore: f.priorityScore,
        exploitability: f.exploitability,
        impactScore: f.impactScore,
        assetCriticality: f.assetCriticality,
        ethical: { generateExploits: false, executeExploits: false },
      },
    };
  });
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "OmniVigil",
            informationUri: "https://omnivigil.example",
            rules: [...new Set(input.findings.map((f) => f.detectorId))].map((id) => ({
              id,
              shortDescription: { text: id },
            })),
          },
        },
        results,
      },
    ],
  };
  return {
    format: "sarif",
    title: input.title,
    summary: executiveSummary(input),
    body: JSON.stringify(sarif, null, 2),
    contentType: "application/sarif+json",
  };
}
