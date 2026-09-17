"use client";

import { useEffect, useState } from "react";
import { AppNav } from "@/components/app-nav";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { apiFetch } from "@/lib/api";

interface Project {
  id: string;
  name: string;
  description: string | null;
  status: string;
}

export default function ProjectsPage() {
  const [projects, setProjects] = useState<Project[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const token = window.sessionStorage.getItem("omnivigil.signedIn");
    if (!token) {
      setError("Sign in to load projects for this tenant.");
      setProjects([]);
      return;
    }
    apiFetch<Project[]>("/v1/projects", { token })
      .then(setProjects)
      .catch((err: unknown) => {
        setError(err instanceof Error ? err.message : "Unable to load projects.");
        setProjects([]);
      });
  }, []);

  return (
    <div className="min-h-screen">
      <AppNav />
      <main className="mx-auto flex max-w-4xl flex-col gap-8 px-6 py-12">
      <header className="flex items-center justify-between">
        <div>
          <p className="text-xs font-medium uppercase tracking-[0.2em] text-primary">OmniVigil</p>
          <h1 className="text-3xl font-semibold tracking-tight">Projects</h1>
          <p className="text-sm text-muted-foreground">
            Tenant-scoped inventory. Orchestrated scans correlate blockchain and traditional engines.
          </p>
        </div>
      </header>

      {error ? (
        <Card>
          <CardHeader>
            <CardTitle>Workspace unavailable</CardTitle>
            <CardDescription>{error}</CardDescription>
          </CardHeader>
        </Card>
      ) : null}

      <div className="grid gap-4">
        {(projects ?? []).map((project) => (
          <Card key={project.id}>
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
        ))}
        {projects?.length === 0 && !error ? (
          <Card>
            <CardHeader>
              <CardTitle>No projects yet</CardTitle>
              <CardDescription>
                Create one with <code>POST /v1/projects</code>.
              </CardDescription>
            </CardHeader>
          </Card>
        ) : null}
      </div>
      </main>
    </div>
  );
}
