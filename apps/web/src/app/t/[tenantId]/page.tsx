import Link from "next/link";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { projectPath } from "@/lib/paths";
import { requireTenantSession, rerouteApiError, serverApi } from "@/lib/server-api";
import type { ApiProject, ApiTenant } from "@/lib/types";

export const revalidate = 15;

export default async function TenantHomePage({
  params,
}: {
  params: Promise<{ tenantId: string }>;
}) {
  const { tenantId } = await params;
  await requireTenantSession(tenantId);
  let tenant: ApiTenant;
  let projects: ApiProject[];
  try {
    [tenant, projects] = await Promise.all([
      serverApi<ApiTenant>(`/v1/tenants/${tenantId}`, { tags: [`tenant-${tenantId}`] }),
      serverApi<ApiProject[]>("/v1/projects", { tags: [`tenant-${tenantId}-projects`] }),
    ]);
  } catch (error) {
    rerouteApiError(error);
  }

  return (
    <main className="mx-auto flex max-w-6xl flex-col gap-8 px-6 py-10">
      <header>
        <p className="text-xs uppercase tracking-[0.2em] text-primary">{tenant.name}</p>
        <h1 className="text-3xl font-semibold tracking-tight">Projects</h1>
        <p className="text-sm text-muted-foreground">
          Multi-tenant workspace. Open a project to inspect scans, AI-ranked findings, and attack-path narratives.
        </p>
      </header>
      <div className="grid gap-4 md:grid-cols-2">
        {projects.map((project) => (
          <Link key={project.id} href={projectPath(tenantId, project.id)}>
            <Card className="h-full transition hover:border-primary/60">
              <CardHeader>
                <CardTitle>{project.name}</CardTitle>
                <CardDescription>{project.description ?? "No description"}</CardDescription>
              </CardHeader>
              <CardContent>
                <p className="font-mono text-xs text-muted-foreground">
                  {project.id} · {project.status}
                </p>
              </CardContent>
            </Card>
          </Link>
        ))}
        {projects.length === 0 ? (
          <Card>
            <CardHeader>
              <CardTitle>No projects yet</CardTitle>
              <CardDescription>Create one with POST /v1/projects.</CardDescription>
            </CardHeader>
          </Card>
        ) : null}
      </div>
    </main>
  );
}
