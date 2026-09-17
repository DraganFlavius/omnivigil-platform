import { executiveSummary, severityCounts } from "./summary.js";
import type { ReportInput, RenderedReport } from "./types.js";

export function renderMarkdown(input: ReportInput): RenderedReport {
  const summary = executiveSummary(input);
  const counts = severityCounts(input.findings);
  const ranked = [...input.findings].sort((a, b) => b.priorityScore - a.priorityScore);
  const parts = [
    `# ${input.title}`,
    "",
    `**Classification:** Owner-only. Do not distribute outside ${input.tenantName}.`,
    "",
    "## Executive Summary",
    "",
    summary,
    "",
    `| Severity | Count |`,
    `| --- | ---: |`,
    `| Critical | ${counts.critical} |`,
    `| High | ${counts.high} |`,
    `| Medium | ${counts.medium} |`,
    `| Low | ${counts.low} |`,
    `| Info | ${counts.info} |`,
    "",
    "## Technical Deep-Dive",
    "",
  ];
  for (const f of ranked) {
    parts.push(
      `### ${f.title}`,
      "",
      `- **Priority:** ${f.priorityScore}/100 (exploitability ${f.exploitability} × impact ${f.impactScore} × criticality ${f.assetCriticality})`,
      `- **Severity / AI confidence:** ${f.severity} / ${f.confidence}/100 (${typeof f.evidence.confidenceScore === "number" ? (f.evidence.confidenceScore as number) : (f.confidence / 100).toFixed(2)} score)`,
      `- **Asset:** ${f.assetName} (${f.assetType})`,
      `- **CWE:** ${f.cweIds.join(", ") || "—"}`,
      `- **Engine:** ${f.engines.join(", ")}`,
      "",
      f.description,
      "",
      "#### Owner Action",
      "",
      f.ownerAction,
      "",
    );
    if (f.patchSnippet) {
      parts.push("#### Remediation sketch (defensive)", "", "```", f.patchSnippet, "```", "");
    }
  }
  parts.push("## Prioritized Remediation Roadmap", "");
  ranked.forEach((f, i) => {
    parts.push(`${i + 1}. **${f.title}** — priority ${f.priorityScore}. ${f.ownerAction.split(".")[0]}.`);
  });
  if (input.attackPaths.length) {
    parts.push("", "## Attack path narratives", "");
    for (const p of input.attackPaths) {
      parts.push(`- **${p.title}** (${p.severity}): ${p.description}`);
    }
  }
  parts.push("", "---", "", "_OmniVigil does not generate or execute exploits._", "");
  return {
    format: "markdown",
    title: input.title,
    summary,
    body: parts.join("\n"),
    contentType: "text/markdown; charset=utf-8",
  };
}
