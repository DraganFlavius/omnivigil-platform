"use client";

import { useMemo, useState } from "react";
import { AttackGraphViewer } from "@/components/attack-graph-viewer";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { UnifiedDiffViewer } from "@/components/unified-diff-viewer";
import { apiFetch } from "@/lib/api";
import { ownerActionSteps } from "@/lib/owner-action";
import { findingConfidenceScore } from "@/lib/scan-metrics";
import { getToken } from "@/lib/session";
import type { ApiAsset, ApiAttackPath, ApiFinding } from "@/lib/types";

const SEVERITY_VARIANT = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
  info: "info",
} as const;

function locationLabel(finding: ApiFinding): string {
  if (finding.location.kind === "source") {
    return `${finding.location.filePath}:${finding.location.startLine}-${finding.location.endLine}`;
  }
  return `chain ${finding.location.chainId} / ${finding.location.address}`;
}

export function FindingDetailView({
  finding: initial,
  assets = [],
  attackPaths = [],
}: {
  finding: ApiFinding;
  assets?: ApiAsset[];
  attackPaths?: ApiAttackPath[];
}) {
  const [finding, setFinding] = useState(initial);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const score = findingConfidenceScore(finding);
  const steps = useMemo(() => ownerActionSteps(finding.ownerAction), [finding.ownerAction]);
  const relatedPaths = useMemo(
    () => attackPaths.filter((path) => path.findingIds.includes(finding.id)),
    [attackPaths, finding.id],
  );
  const graphEdges = finding.attackPathEdges?.length
    ? finding.attackPathEdges
    : relatedPaths.flatMap((path) => path.edges);
  const graphNodes = relatedPaths.flatMap((path) => path.nodes);

  async function sendFeedback(decision: "confirm" | "false_positive" | "mitigated") {
    const token = getToken();
    if (!token) {
      setError("Sign in to record triage.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const updated = await apiFetch<ApiFinding>(`/v1/findings/${finding.id}/feedback`, {
        token,
        method: "PATCH",
        body: JSON.stringify({ decision }),
      });
      setFinding(updated);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Unable to record feedback.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <header className="space-y-2">
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant={SEVERITY_VARIANT[finding.severity]}>{finding.severity}</Badge>
          <Badge variant="outline">{finding.status.replace("_", " ")}</Badge>
        </div>
        <h1 className="text-3xl font-semibold tracking-tight">{finding.title}</h1>
        <p className="text-sm text-muted-foreground">
          Priority {finding.priorityScore}/100 · AI confidence {(score * 100).toFixed(0)}% ({score.toFixed(2)}) · FP{" "}
          {finding.falsePositiveProbability}% · {locationLabel(finding)}
        </p>
      </header>

      {error ? <p className="text-sm text-destructive">{error}</p> : null}

      <Tabs defaultValue="overview">
        <TabsList>
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="remediation">Remediation</TabsTrigger>
          <TabsTrigger value="attack-path">Attack path</TabsTrigger>
        </TabsList>
        <TabsContent value="overview" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Triage</CardTitle>
              <CardDescription>
                Confirm, mark as false positive, or mark mitigated. Decisions calibrate confidence. Never an exploit
                payload.
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-wrap gap-2">
              <Button disabled={busy} onClick={() => void sendFeedback("confirm")}>
                Confirm
              </Button>
              <Button disabled={busy} variant="outline" onClick={() => void sendFeedback("false_positive")}>
                Mark as False Positive
              </Button>
              <Button disabled={busy} variant="outline" onClick={() => void sendFeedback("mitigated")}>
                Mitigated
              </Button>
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle>Evidence & metadata</CardTitle>
              <CardDescription>
                {finding.asset?.name ?? finding.assetId} · CWE {finding.cweIds.join(", ") || "—"}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3 text-sm">
              <p>{finding.description}</p>
              <p>
                <span className="font-medium">Impact:</span> {finding.impact}
              </p>
              <p>
                <span className="font-medium">Recommendation:</span> {finding.recommendation}
              </p>
              <pre className="overflow-x-auto rounded-md bg-muted p-4 text-xs">
                {JSON.stringify(finding.evidence, null, 2)}
              </pre>
            </CardContent>
          </Card>
        </TabsContent>
        <TabsContent value="remediation" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Owner action</CardTitle>
              <CardDescription>Numbered defensive steps. Never an exploit payload.</CardDescription>
            </CardHeader>
            <CardContent>
              <ol className="list-decimal space-y-2 pl-5 text-sm">
                {steps.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ol>
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle>AI remediation patch</CardTitle>
              <CardDescription>
                Unified diff / patch sketch generated as `patchSnippet`. Review before applying in the owner repository.
              </CardDescription>
            </CardHeader>
            <CardContent>
              {finding.patchSnippet ? (
                <UnifiedDiffViewer patch={finding.patchSnippet} />
              ) : (
                <p className="text-sm text-muted-foreground">No defensive patch sketch for this finding.</p>
              )}
            </CardContent>
          </Card>
        </TabsContent>
        <TabsContent value="attack-path">
          <Card>
            <CardHeader>
              <CardTitle>Exploit narrative</CardTitle>
              <CardDescription>
                Directed owner-only path from `attackPathEdges`. Descriptive only — OmniVigil does not generate exploits.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <AttackGraphViewer
                title={finding.title}
                edges={graphEdges}
                nodes={graphNodes}
                assets={assets}
              />
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
