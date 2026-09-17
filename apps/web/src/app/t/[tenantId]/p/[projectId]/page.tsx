import Link from "next/link";
import { notFound } from "next/navigation";
import { ScanOverview } from "@/components/scan-overview";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { scanMetrics } from "@/lib/scan-metrics";
import { listAllFindings } from "@/lib/findings-query";
import { scanPath } from "@/lib/paths";
import { requireTenantSession, rerouteApiError, serverApi } from "@/lib/server-api";
import type { ApiProject, ApiScan, DashboardPayload, Paginated } from "@/lib/types";

export const revalidate = 15;

export default async function ProjectOverviewPage({
  params,
}: {
  params: Promise<{ tenantId: string; projectId: string }>;
}) {
  const { tenantId, projectId } = await params;
  await requireTenantSession(tenantId);

  let project: ApiProject;
  let dashboard: DashboardPayload;
  let scans: Paginated<ApiScan>;
  let findings;
  try {
    [project, dashboard, scans, findings] = await Promise.all([
      serverApi<ApiProject>(`/v1/projects/${projectId}`, { tags: [`project-${projectId}`] }),
      serverApi<DashboardPayload>(`/v1/dashboard?projectId=${projectId}`, {
        tags: [`project-${projectId}-dashboard`],
      }),
      serverApi<Paginated<ApiScan>>(`/v1/scans?projectId=${projectId}&pageSize=25`, {
        tags: [`project-${projectId}-scans`],
      }),
      listAllFindings(`projectId=${projectId}`),
    ]);
  } catch (error) {
    rerouteApiError(error);
  }
  if (project.tenantId !== tenantId) notFound();
  const metrics = scanMetrics(findings);

  return (
    <main className="mx-auto flex max-w-6xl flex-col gap-8 px-6 py-10">
      <ScanOverview
        title={project.name}
        subtitle={project.description ?? "Project-level severity mix and average AI confidence."}
        metrics={{
          ...metrics,
          averageConfidenceScore: dashboard.averageConfidenceScore || metrics.averageConfidenceScore,
          averageConfidencePercent:
            dashboard.averageConfidenceScore > 0
              ? Math.round(dashboard.averageConfidenceScore * 1000) / 10
              : metrics.averageConfidencePercent,
        }}
      />
      <Card>
        <CardHeader>
          <CardTitle>Scans</CardTitle>
          <CardDescription>Open a scan for the findings table and React Flow attack graph.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {scans.items.map((scan) => (
            <Link
              key={scan.id}
              href={scanPath(tenantId, projectId, scan.id)}
              className="block rounded-md border border-border px-4 py-3 transition hover:border-primary/60"
            >
              <p className="text-sm font-medium">
                {scan.engine} · {scan.status} · {scan.trigger}
              </p>
              <p className="font-mono text-xs text-muted-foreground">{scan.id}</p>
            </Link>
          ))}
          {scans.items.length === 0 ? (
            <p className="text-sm text-muted-foreground">No scans yet. Enqueue one with POST /v1/scans.</p>
          ) : null}
        </CardContent>
      </Card>
    </main>
  );
}
