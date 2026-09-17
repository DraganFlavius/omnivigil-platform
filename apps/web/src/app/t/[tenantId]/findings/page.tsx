import { FindingsTable } from "@/components/findings-table";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { listAllFindings } from "@/lib/findings-query";
import { findingPath } from "@/lib/paths";
import { requireTenantSession, rerouteApiError, serverApi } from "@/lib/server-api";
import type { ApiAsset, ApiProject } from "@/lib/types";

export const revalidate = 15;

export default async function TenantFindingsPage({
  params,
}: {
  params: Promise<{ tenantId: string }>;
}) {
  const { tenantId } = await params;
  await requireTenantSession(tenantId);
  let findings;
  let projects: ApiProject[];
  try {
    [findings, projects] = await Promise.all([
      listAllFindings(""),
      serverApi<ApiProject[]>("/v1/projects", { tags: [`tenant-${tenantId}-projects`] }),
    ]);
  } catch (error) {
    rerouteApiError(error);
  }

  const assetsNested = await Promise.all(
    projects.map((project) =>
      serverApi<ApiAsset[]>(`/v1/projects/${project.id}/assets`, { tags: [`project-${project.id}-assets`] }).catch(
        () => [] as ApiAsset[],
      ),
    ),
  );
  const assets = assetsNested.flat();

  return (
    <main className="mx-auto flex max-w-6xl flex-col gap-8 px-6 py-10">
      <header>
        <h1 className="text-3xl font-semibold tracking-tight">Findings</h1>
        <p className="text-sm text-muted-foreground">
          Tenant-wide ranked findings. Open a row for remediation diffs and attack-path visualization.
        </p>
      </header>
      <Card>
        <CardHeader>
          <CardTitle>All findings</CardTitle>
          <CardDescription>Faceted filtering hides likely false positives by default.</CardDescription>
        </CardHeader>
        <CardContent>
          <FindingsTable
            findings={findings}
            assets={assets}
            hrefFor={(finding) => findingPath(tenantId, finding.projectId, finding.scanId, finding.id)}
          />
        </CardContent>
      </Card>
    </main>
  );
}
