import Link from "next/link";
import { notFound } from "next/navigation";
import { AttackGraphViewer } from "@/components/attack-graph-viewer";
import { FindingsTable } from "@/components/findings-table";
import { ScanOverview } from "@/components/scan-overview";
import { buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { listAllFindings } from "@/lib/findings-query";
import { findingPath, scanExportPath } from "@/lib/paths";
import { scanMetrics } from "@/lib/scan-metrics";
import { requireTenantSession, rerouteApiError, serverApi } from "@/lib/server-api";
import type { ApiAsset, ApiAttackPath, ApiProject, ApiScan, ApiTenant, DashboardPayload } from "@/lib/types";
import { cn } from "@/lib/utils";

export const revalidate = 15;

export default async function ScanOverviewPage({
  params,
}: {
  params: Promise<{ tenantId: string; projectId: string; scanId: string }>;
}) {
  const { tenantId, projectId, scanId } = await params;
  await requireTenantSession(tenantId);

  let tenant: ApiTenant;
  let project: ApiProject;
  let scan: ApiScan;
  let dashboard: DashboardPayload;
  let findings;
  let assets: ApiAsset[];
  let paths: ApiAttackPath[];
  try {
    [tenant, project, scan, dashboard, findings, assets, paths] = await Promise.all([
      serverApi<ApiTenant>(`/v1/tenants/${tenantId}`, { tags: [`tenant-${tenantId}`] }),
      serverApi<ApiProject>(`/v1/projects/${projectId}`, { tags: [`project-${projectId}`] }),
      serverApi<ApiScan>(`/v1/scans/${scanId}`, { tags: [`scan-${scanId}`] }),
      serverApi<DashboardPayload>(`/v1/dashboard?projectId=${projectId}&scanId=${scanId}`, {
        tags: [`scan-${scanId}-dashboard`],
      }),
      listAllFindings(`projectId=${projectId}&scanId=${scanId}`),
      serverApi<ApiAsset[]>(`/v1/projects/${projectId}/assets`, { tags: [`project-${projectId}-assets`] }),
      serverApi<ApiAttackPath[]>(`/v1/attack-paths?projectId=${projectId}`, {
        tags: [`project-${projectId}-paths`],
      }),
    ]);
  } catch (error) {
    rerouteApiError(error);
  }

  if (scan.projectId !== projectId || scan.tenantId !== tenantId || project.tenantId !== tenantId) {
    notFound();
  }

  const metrics = scanMetrics(findings);
  const relatedPaths = paths.filter((path) => path.findingIds.some((id) => findings.some((finding) => finding.id === id)));
  const selected = relatedPaths[0] ?? paths[0];
  const unionEdges = findings.flatMap((finding) => finding.attackPathEdges ?? []);

  return (
    <main className="mx-auto flex max-w-6xl flex-col gap-8 px-6 py-10">
      <ScanOverview
        title={`${project.name} · ${scan.engine} scan`}
        subtitle={`${tenant.name} · ${scan.status} · owner-only reporting. Average AI confidence from the refinement pipeline.`}
        metrics={{
          ...metrics,
          averageConfidenceScore: dashboard.averageConfidenceScore || metrics.averageConfidenceScore,
          averageConfidencePercent:
            dashboard.averageConfidenceScore > 0
              ? Math.round(dashboard.averageConfidenceScore * 1000) / 10
              : metrics.averageConfidencePercent,
        }}
      />

      <div className="flex flex-wrap gap-2">
        {(["sarif", "markdown", "pdf"] as const).map((format) => (
          <Link
            key={format}
            href={scanExportPath(tenantId, projectId, scanId, format)}
            className={cn(buttonVariants({ variant: "outline", size: "sm" }))}
          >
            Export {format.toUpperCase()}
          </Link>
        ))}
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Findings</CardTitle>
          <CardDescription>
            Faceted table with severity, title, asset, AI confidence, and status. Default facet hides FP &gt; 80.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <FindingsTable
            findings={findings}
            assets={assets}
            hrefFor={(finding) => findingPath(tenantId, projectId, scanId, finding.id)}
          />
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Attack path</CardTitle>
          <CardDescription>
            {selected?.title ?? "Synthesized from finding.attackPathEdges"}. Nodes styled by asset type (Contract vs WebApp).
          </CardDescription>
        </CardHeader>
        <CardContent>
          <AttackGraphViewer
            title={selected?.title ?? scan.id}
            edges={selected?.edges?.length ? selected.edges : unionEdges}
            nodes={selected?.nodes ?? []}
            assets={assets}
          />
        </CardContent>
      </Card>
    </main>
  );
}
