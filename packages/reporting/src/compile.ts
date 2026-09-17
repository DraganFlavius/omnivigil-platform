import type { Finding, ReportFormat, Scan } from "@omnivigil/core";
import { renderCsv } from "./csv.js";
import { reportInputFromScan, type ScanReportContext } from "./from-core.js";
import { omnivigilFingerprint, renderEvidencePack } from "./evidence.js";
import { renderMarkdown } from "./markdown.js";
import { renderPdfBytes } from "./pdf.js";
import { renderSarif } from "./sarif.js";
import { executiveSummary, severityCounts } from "./summary.js";
import type { ReportInput, RenderedReport } from "./types.js";

export function renderPdf(input: ReportInput): RenderedReport {
  const summary = executiveSummary(input);
  const counts = severityCounts(input.findings);
  const ranked = [...input.findings].sort((a, b) => b.priorityScore - a.priorityScore);
  const deepDive = ranked
    .map((f) => {
      const patch = f.patchSnippet ? `\nRemediation sketch:\n${f.patchSnippet}` : "";
      return `${f.title}\nPriority ${f.priorityScore}/100 (E${f.exploitability} × I${f.impactScore} × C${f.assetCriticality}). ${f.severity}/${f.confidence}. ${f.assetName}.\n${f.description}\nOwner Action: ${f.ownerAction}${patch}\n${omnivigilFingerprint(f)} ${f.detectorId}`;
    })
    .join("\n\n");
  const roadmap = ranked.map((f, i) => `${i + 1}. ${f.title} — ${f.priorityScore}/100. ${f.ownerAction}`).join("\n");
  const bytes = renderPdfBytes(input.title, [
    {
      heading: "1. Executive Summary",
      body: `${summary}\nCritical ${counts.critical}  High ${counts.high}  Medium ${counts.medium}  Low ${counts.low}  Info ${counts.info}`,
    },
    { heading: "2. Technical Deep-Dive", body: deepDive || "No findings in this reporting window." },
    { heading: "3. Prioritized Remediation Roadmap", body: roadmap || "No remediation items." },
  ]);
  return {
    format: "pdf",
    title: input.title,
    summary,
    body: Buffer.from(bytes).toString("base64"),
    contentType: "application/pdf",
  };
}

/** Binary PDF buffer for API downloads (no Puppeteer / Chromium in CI). */
export function renderPdfBuffer(input: ReportInput): Buffer {
  return Buffer.from(renderPdf(input).body, "base64");
}

export function compileReport(input: ReportInput, format: ReportFormat): RenderedReport {
  if (format === "json" || format === "evidence_json") return renderEvidencePack(input, format);
  if (format === "csv") return renderCsv(input);
  if (format === "sarif") return renderSarif(input);
  if (format === "pdf") return renderPdf(input);
  return renderMarkdown(input);
}

export function compileScanReport(
  scan: Pick<Scan, "id" | "engine" | "status">,
  findings: Finding[],
  context: ScanReportContext,
  format: ReportFormat,
): RenderedReport {
  return compileReport(reportInputFromScan(scan, findings, context), format);
}

export const PACKAGE_ID = "reporting" as const;
export const PACKAGE_IMPLEMENTED = true;
