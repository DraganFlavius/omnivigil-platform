"use client";

import { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { AppNav } from "@/components/app-nav";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { apiFetch } from "@/lib/api";
import { getToken } from "@/lib/session";

interface Mapping {
  framework: string;
  controlId: string;
  controlTitle: string;
  rationale: string;
}

interface Finding {
  id: string;
  title: string;
  description: string;
  severity: string;
  confidence: number;
  exploitability: number;
  impactScore: number;
  assetCriticality: number;
  priorityScore: number;
  ownerAction: string;
  patchSnippet: string | null;
  recommendation: string;
  impact: string;
  status: string;
  falsePositiveProbability: number;
  complianceMappings?: Mapping[];
}

export default function FindingDetailPage() {
  const params = useParams<{ id: string }>();
  const [finding, setFinding] = useState<Finding | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  function load() {
    const token = getToken();
    if (!token) {
      setError("Sign in to view this finding.");
      return;
    }
    apiFetch<Finding>(`/v1/findings/${params.id}`, { token })
      .then(setFinding)
      .catch((err: unknown) => setError(err instanceof Error ? err.message : "Unable to load finding."));
  }

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [params.id]);

  async function sendFeedback(decision: "confirm" | "false_positive" | "mitigated") {
    const token = getToken();
    if (!token || !finding) return;
    setBusy(true);
    setError(null);
    try {
      const updated = await apiFetch<Finding>(`/v1/findings/${finding.id}/feedback`, {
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
    <div className="min-h-screen">
      <AppNav />
      <main className="mx-auto flex max-w-4xl flex-col gap-6 px-6 py-10">
        {error ? (
          <Card>
            <CardHeader>
              <CardTitle>Finding unavailable</CardTitle>
              <CardDescription>{error}</CardDescription>
            </CardHeader>
          </Card>
        ) : null}
        {finding ? (
          <>
            <header>
              <p className="text-xs uppercase tracking-[0.2em] text-primary">{finding.severity}</p>
              <h1 className="text-3xl font-semibold tracking-tight">{finding.title}</h1>
              <p className="text-sm text-muted-foreground">
                Priority {finding.priorityScore}/100 = {finding.exploitability} × {finding.impactScore} ×{" "}
                {finding.assetCriticality} / 10 · confidence {finding.confidence} · {finding.status}
              </p>
            </header>
            <Card>
              <CardHeader>
                <CardTitle>Triage</CardTitle>
                <CardDescription>
                  Confirm, mark as false positive, or mark mitigated. Decisions calibrate confidence and train the
                  next scoring model. Never an exploit payload.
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
                <CardTitle>Owner Action</CardTitle>
                <CardDescription>Defensive next step for the asset owner. Never an exploit payload.</CardDescription>
              </CardHeader>
              <CardContent>
                <p className="text-sm">{finding.ownerAction}</p>
              </CardContent>
            </Card>
            {finding.patchSnippet ? (
              <Card>
                <CardHeader>
                  <CardTitle>Ready-to-apply patch sketch</CardTitle>
                  <CardDescription>Hardening snippet. Review before applying in the owner repository.</CardDescription>
                </CardHeader>
                <CardContent>
                  <pre className="overflow-x-auto rounded-md bg-muted p-4 text-xs">{finding.patchSnippet}</pre>
                </CardContent>
              </Card>
            ) : null}
            <Card>
              <CardHeader>
                <CardTitle>Technical detail</CardTitle>
              </CardHeader>
              <CardContent className="space-y-3 text-sm">
                <p>{finding.description}</p>
                <p>
                  <span className="font-medium">Impact:</span> {finding.impact}
                </p>
                <p>
                  <span className="font-medium">Recommendation:</span> {finding.recommendation}
                </p>
              </CardContent>
            </Card>
            {(finding.complianceMappings ?? []).length > 0 ? (
              <Card>
                <CardHeader>
                  <CardTitle>Compliance mappings</CardTitle>
                  <CardDescription>SOC 2 Type II, ISO/IEC 27001:2022, OWASP ASVS 4.0, MiCA.</CardDescription>
                </CardHeader>
                <CardContent className="space-y-2 text-sm">
                  {(finding.complianceMappings ?? []).map((m) => (
                    <p key={`${m.framework}-${m.controlId}`}>
                      <span className="font-medium uppercase">{m.framework}</span> {m.controlId} — {m.controlTitle}.{" "}
                      {m.rationale}
                    </p>
                  ))}
                </CardContent>
              </Card>
            ) : null}
          </>
        ) : null}
      </main>
    </div>
  );
}
