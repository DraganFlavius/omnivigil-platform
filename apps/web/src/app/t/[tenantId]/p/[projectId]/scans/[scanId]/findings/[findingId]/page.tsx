import { FindingDetailView } from "@/components/finding-detail-view";
import { notFound } from "next/navigation";
import { requireTenantSession, rerouteApiError, serverApi } from "@/lib/server-api";
import type { ApiAsset, ApiAttackPath, ApiFinding } from "@/lib/types";

export const revalidate = 15;

export default async function FindingDetailPage({
  params,
}: {
  params: Promise<{ tenantId: string; projectId: string; scanId: string; findingId: string }>;
}) {
  const { tenantId, projectId, scanId, findingId } = await params;
  await requireTenantSession(tenantId);

  let finding: ApiFinding;
  let assets: ApiAsset[];
  let paths: ApiAttackPath[];
  try {
    [finding, assets, paths] = await Promise.all([
      serverApi<ApiFinding>(`/v1/findings/${findingId}`, { revalidate: false }),
      serverApi<ApiAsset[]>(`/v1/projects/${projectId}/assets`, { tags: [`project-${projectId}-assets`] }),
      serverApi<ApiAttackPath[]>(`/v1/attack-paths?projectId=${projectId}`, {
        tags: [`project-${projectId}-paths`],
      }),
    ]);
  } catch (error) {
    rerouteApiError(error);
  }

  if (finding.tenantId !== tenantId || finding.projectId !== projectId || finding.scanId !== scanId) {
    notFound();
  }

  return (
    <main className="mx-auto flex max-w-4xl flex-col gap-8 px-6 py-10">
      <FindingDetailView finding={finding} assets={assets} attackPaths={paths} />
    </main>
  );
}
