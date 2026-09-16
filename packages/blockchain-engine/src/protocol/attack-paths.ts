import type { EngineAttackPath, EngineFindingDraft } from "../types.js";
import { worseSeverity } from "../confidence.js";
import type { CallGraph } from "./call-graph.js";
import { entryToSinkPaths } from "./call-graph.js";

export function buildAttackPaths(
  findings: EngineFindingDraft[],
  graph: CallGraph,
): EngineAttackPath[] {
  const paths: EngineAttackPath[] = [];
  const critical = findings.filter((f) => f.severity === "critical" || f.severity === "high");
  if (critical.length >= 2) {
    const severity = critical.reduce((s, f) => worseSeverity(s, f.severity), critical[0]!.severity);
    paths.push({
      title: "Combined high-severity path (descriptive)",
      description: `Multiple high-impact weaknesses interact: ${critical
        .map((f) => f.detectorId)
        .slice(0, 6)
        .join(", ")}. An attacker who can reach an unauthenticated entry point may chain these issues. This path is descriptive and is not an executable exploit.`,
      severity,
      detectorIds: critical.map((f) => f.detectorId),
      nodes: critical.slice(0, 6).map((f, i) => ({
        id: `f${i}`,
        label: f.title,
      })),
      edges: critical.slice(1, 6).map((_, i) => ({
        from: `f${i}`,
        to: `f${i + 1}`,
        label: "may enable",
      })),
    });
  }

  const graphPaths = entryToSinkPaths(graph, 6);
  for (const gp of graphPaths.slice(0, 3)) {
    const related = findings.filter((f) =>
      gp.nodes.some((n) => (f.evidence.functionName as string | undefined) && n.includes(String(f.evidence.functionName))),
    );
    if (related.length === 0 && findings.length === 0) continue;
    paths.push({
      title: `Call-graph path ${gp.nodes[0]} → external call`,
      description: `Untrusted entry ${gp.nodes[0]} can reach an external call sink. Review authorization and CEI along this path. Not an exploit chain.`,
      severity: related.some((f) => f.severity === "critical") ? "high" : "medium",
      detectorIds: related.map((f) => f.detectorId),
      nodes: gp.nodes.map((id) => ({ id, label: id })),
      edges: gp.edges.map((e) => ({ from: e.from, to: e.to, label: e.kind })),
    });
  }
  return paths.slice(0, 8);
}
