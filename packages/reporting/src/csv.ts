import { csvEscape, executiveSummary } from "./summary.js";
import type { ReportInput, RenderedReport } from "./types.js";

export function renderCsv(input: ReportInput): RenderedReport {
  const header = [
    "priority",
    "severity",
    "title",
    "asset",
    "detector",
    "confidence",
    "exploitability",
    "impact",
    "criticality",
    "ownerAction",
  ];
  const rows = [...input.findings]
    .sort((a, b) => b.priorityScore - a.priorityScore)
    .map((f) =>
      [
        String(f.priorityScore),
        f.severity,
        csvEscape(f.title),
        csvEscape(f.assetName),
        csvEscape(f.detectorId),
        String(f.confidence),
        String(f.exploitability),
        String(f.impactScore),
        String(f.assetCriticality),
        csvEscape(f.ownerAction.replace(/\s+/g, " ")),
      ].join(","),
    );
  return {
    format: "csv",
    title: input.title,
    summary: executiveSummary(input),
    body: [header.join(","), ...rows].join("\n"),
    contentType: "text/csv; charset=utf-8",
  };
}
