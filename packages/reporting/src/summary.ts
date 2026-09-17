import type { ActionableFinding } from "@omnivigil/correlation";
import type { ReportInput } from "./types.js";
import { averageConfidenceScore } from "./from-core.js";

export function executiveSummary(input: ReportInput): string {
  const open = input.findings.filter((f) => f.falsePositiveProbability <= 80);
  const critical = open.filter((f) => f.severity === "critical").length;
  const high = open.filter((f) => f.severity === "high").length;
  const medium = open.filter((f) => f.severity === "medium").length;
  const avg = averageConfidenceScore(input.findings);
  const top = [...open].sort((a, b) => b.priorityScore - a.priorityScore).slice(0, 5);
  const lines = [
    `${input.findings.length} findings were synthesized for ${input.projectName} (${input.tenantName}).`,
    `${critical} critical, ${high} high, and ${medium} medium issues remain in scope after suppressing likely false positives (FP > 80).`,
    `Average AI confidence is ${(avg * 100).toFixed(1)}%.`,
    "OmniVigil reports to the owning tenant only and does not generate or execute exploits.",
  ];
  if (top[0]) {
    lines.push(`Highest priority: ${top[0].title} (score ${top[0].priorityScore}/100).`);
  }
  return lines.join(" ");
}

export function severityCounts(findings: ActionableFinding[]): Record<string, number> {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity] += 1;
  return counts;
}

export function csvEscape(value: string): string {
  if (/[",\n]/.test(value)) return `"${value.replace(/"/g, '""')}"`;
  return value;
}
