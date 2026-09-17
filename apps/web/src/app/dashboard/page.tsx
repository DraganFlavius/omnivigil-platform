"use client";

import dynamic from "next/dynamic";
import { useEffect, useMemo, useState } from "react";
import { AppNav } from "@/components/app-nav";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { apiFetch } from "@/lib/api";
import { getToken } from "@/lib/session";
import type { GraphEdge, GraphNode } from "./attack-graph";

const AttackGraph = dynamic(() => import("./attack-graph").then((mod) => mod.AttackGraph), {
  ssr: false,
  loading: () => <p className="text-sm text-muted-foreground">Loading attack graph…</p>,
});

interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

interface AttackPathView {
  id: string;
  title: string;
  description: string;
  severity: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
}

interface WorkflowView {
  id: string;
  scanId: string;
  trigger: string;
  status: string;
  stages: Record<string, { status: string; durationMs: number; detail?: string }>;
  startedAt: string | null;
  completedAt: string | null;
}

interface DashboardPayload {
  findingCount: number;
  openCount: number;
  severity: SeverityCounts;
  averageConfidence?: number;
  averageConfidenceScore?: number;
  priorityBuckets: { urgent: number; scheduled: number; backlog: number };
  attackPaths: AttackPathView[];
  timeline: WorkflowView[];
  ethicalConstraints: { reportToOwnerOnly: boolean; generateExploits: boolean; executeExploits: boolean };
}

const SEVERITY_ORDER: Array<keyof SeverityCounts> = ["critical", "high", "medium", "low", "info"];

export default function DashboardPage() {
  const [data, setData] = useState<DashboardPayload | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selectedPath, setSelectedPath] = useState(0);

  useEffect(() => {
    const token = getToken();
    if (!token) {
      setError("Sign in to load the tenant dashboard.");
      return;
    }
    apiFetch<DashboardPayload>("/v1/dashboard", { token })
      .then(setData)
      .catch((err: unknown) => {
        setError(err instanceof Error ? err.message : "Unable to load dashboard.");
      });
  }, []);

  const total = data ? SEVERITY_ORDER.reduce((sum, key) => sum + data.severity[key], 0) : 0;
  const path = data?.attackPaths[selectedPath];
  const maxSeverity = useMemo(() => Math.max(total, 1), [total]);

  return (
    <div className="min-h-screen">
      <AppNav />
      <main className="mx-auto flex max-w-6xl flex-col gap-8 px-6 py-10">
        <header>
          <h1 className="text-3xl font-semibold tracking-tight">Operations dashboard</h1>
          <p className="text-sm text-muted-foreground">
            Owner-only severity mix, attack paths, and orchestrator timelines. No exploit payloads are stored or rendered.
          </p>
        </header>

        {error ? (
          <Card>
            <CardHeader>
              <CardTitle>Dashboard unavailable</CardTitle>
              <CardDescription>{error}</CardDescription>
            </CardHeader>
          </Card>
        ) : null}

        {data ? (
          <>
            <div className="grid gap-4 md:grid-cols-4">
              <Stat title="Findings" value={String(data.findingCount)} hint={`${data.openCount} open`} />
              <Stat title="Urgent" value={String(data.priorityBuckets.urgent)} hint="Priority ≥ 80" />
              <Stat
                title="Avg AI confidence"
                value={`${((data.averageConfidenceScore ?? (data.averageConfidence ?? 0) / 100) * 100).toFixed(1)}%`}
                hint={`Score ${(data.averageConfidenceScore ?? 0).toFixed(2)}`}
              />
              <Stat title="Backlog" value={String(data.priorityBuckets.backlog)} hint="Priority < 50" />
            </div>

            <Card>
              <CardHeader>
                <CardTitle>Severity distribution</CardTitle>
                <CardDescription>Count of tenant-scoped findings by severity.</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                {SEVERITY_ORDER.map((key) => (
                  <div key={key} className="space-y-1">
                    <div className="flex justify-between text-xs uppercase tracking-wide text-muted-foreground">
                      <span>{key}</span>
                      <span>{data.severity[key]}</span>
                    </div>
                    <div className="h-2 rounded-full bg-muted">
                      <div
                        className="h-2 rounded-full bg-primary"
                        style={{ width: `${(data.severity[key] / maxSeverity) * 100}%` }}
                      />
                    </div>
                  </div>
                ))}
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Attack paths</CardTitle>
                <CardDescription>Directed narratives across engines and assets. Descriptive only.</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                {data.attackPaths.length === 0 ? (
                  <p className="text-sm text-muted-foreground">No correlated attack paths yet. Run an orchestrated scan.</p>
                ) : (
                  <>
                    <div className="flex flex-wrap gap-2">
                      {data.attackPaths.map((item, index) => (
                        <button
                          key={item.id}
                          type="button"
                          className={`rounded-md border px-3 py-1 text-sm ${index === selectedPath ? "border-primary bg-primary/10" : "border-border"}`}
                          onClick={() => setSelectedPath(index)}
                        >
                          {item.title}
                        </button>
                      ))}
                    </div>
                    {path ? (
                      <>
                        <p className="text-sm text-muted-foreground">{path.description}</p>
                        <AttackGraph title={path.title} nodes={path.nodes ?? []} edges={path.edges ?? []} />
                      </>
                    ) : null}
                  </>
                )}
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Execution timeline</CardTitle>
                <CardDescription>Ingest → engines → dedup → AI refine → attack graph → report.</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                {data.timeline.length === 0 ? (
                  <p className="text-sm text-muted-foreground">No workflow runs recorded yet.</p>
                ) : (
                  data.timeline.map((run) => (
                    <div key={run.id} className="rounded-md border border-border p-4">
                      <p className="text-sm font-medium">
                        {run.trigger} · {run.status}
                      </p>
                      <ol className="mt-3 grid gap-2 md:grid-cols-3">
                        {Object.entries(run.stages ?? {}).map(([stage, report]) => (
                          <li key={stage} className="text-xs text-muted-foreground">
                            <span className="font-mono text-foreground">{stage}</span> · {report.status} · {report.durationMs}ms
                            {report.detail ? ` · ${report.detail}` : ""}
                          </li>
                        ))}
                      </ol>
                    </div>
                  ))
                )}
              </CardContent>
            </Card>

            <p className="text-xs text-muted-foreground">
              Owner-only={String(data.ethicalConstraints.reportToOwnerOnly)} · generateExploits=
              {String(data.ethicalConstraints.generateExploits)} · executeExploits=
              {String(data.ethicalConstraints.executeExploits)}
            </p>
          </>
        ) : null}
      </main>
    </div>
  );
}

function Stat({ title, value, hint }: { title: string; value: string; hint: string }) {
  return (
    <Card>
      <CardHeader>
        <CardDescription>{title}</CardDescription>
        <CardTitle className="text-3xl">{value}</CardTitle>
      </CardHeader>
      <CardContent>
        <p className="text-xs text-muted-foreground">{hint}</p>
      </CardContent>
    </Card>
  );
}
