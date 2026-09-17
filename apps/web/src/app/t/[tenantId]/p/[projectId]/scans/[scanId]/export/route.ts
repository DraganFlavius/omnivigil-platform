import { compileScanReport } from "@omnivigil/reporting";
import { REPORT_FORMATS, type Finding, type ReportFormat } from "@omnivigil/core";
import { listAllFindings } from "@/lib/findings-query";
import { requireTenantSession, serverApi } from "@/lib/server-api";
import type { ApiAsset, ApiAttackPath, ApiProject, ApiScan, ApiTenant } from "@/lib/types";

export const runtime = "nodejs";

function isReportFormat(value: string): value is ReportFormat {
  return (REPORT_FORMATS as readonly string[]).includes(value);
}

export async function GET(
  request: Request,
  context: { params: Promise<{ tenantId: string; projectId: string; scanId: string }> },
) {
  const { tenantId, projectId, scanId } = await context.params;
  await requireTenantSession(tenantId);
  const url = new URL(request.url);
  const requested = url.searchParams.get("format") ?? "sarif";
  const format: ReportFormat = isReportFormat(requested) ? requested : "sarif";

  const [tenant, project, scan, findings, assets, paths] = await Promise.all([
    serverApi<ApiTenant>(`/v1/tenants/${tenantId}`, { revalidate: 15 }),
    serverApi<ApiProject>(`/v1/projects/${projectId}`, { revalidate: 15 }),
    serverApi<ApiScan>(`/v1/scans/${scanId}`, { revalidate: 15 }),
    listAllFindings(`projectId=${projectId}&scanId=${scanId}`),
    serverApi<ApiAsset[]>(`/v1/projects/${projectId}/assets`, { revalidate: 30 }),
    serverApi<ApiAttackPath[]>(`/v1/attack-paths?projectId=${projectId}`, { revalidate: 30 }),
  ]);

  const rendered = compileScanReport(
    scan,
    findings as unknown as Finding[],
    {
      tenantName: tenant.name,
      projectName: project.name,
      assets: assets.map((asset) => ({ id: asset.id, name: asset.name, type: asset.type })),
      attackPaths: paths.map((path) => ({
        title: path.title,
        description: path.description,
        severity: path.severity,
        detectorIds: path.findingIds,
        nodes: path.nodes,
        edges: path.edges,
      })),
      generatedAt: new Date(),
    },
    format,
  );

  const filename = `omnivigil-${scanId.slice(0, 8)}.${format === "markdown" ? "md" : format === "sarif" ? "sarif.json" : format}`;
  if (format === "pdf") {
    const bytes = Buffer.from(rendered.body, "base64");
    return new Response(bytes, {
      headers: {
        "Content-Type": rendered.contentType,
        "Content-Disposition": `attachment; filename="${filename}"`,
        "Cache-Control": "private, max-age=60",
      },
    });
  }

  return new Response(rendered.body, {
    headers: {
      "Content-Type": rendered.contentType,
      "Content-Disposition": `attachment; filename="${filename}"`,
      "Cache-Control": "private, max-age=60",
    },
  });
}
