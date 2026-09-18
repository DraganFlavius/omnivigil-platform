import { Suspense } from "react";
import { ProjectConsole } from "./project-console";

export default async function ProjectPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return (
    <Suspense fallback={<p className="p-4 text-sm text-muted-foreground">Loading…</p>}>
      <ProjectConsole projectId={id} />
    </Suspense>
  );
}
