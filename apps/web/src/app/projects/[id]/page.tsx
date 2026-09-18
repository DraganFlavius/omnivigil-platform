import { Suspense } from "react";
import { redirect } from "next/navigation";
import { getServerToken } from "@/lib/server-api";
import { ProjectConsole } from "./project-console";

export default async function ProjectPage({ params }: { params: Promise<{ id: string }> }) {
  const token = await getServerToken();
  if (!token) redirect("/login?next=/projects");
  const { id } = await params;
  return (
    <Suspense fallback={<p className="p-4 text-sm text-muted-foreground">Loading…</p>}>
      <ProjectConsole projectId={id} />
    </Suspense>
  );
}
