"use client";

import Link from "next/link";
import { FormEvent, useEffect, useState } from "react";
import { OperatorNav } from "@/components/operator-nav";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ApiError, apiFetch } from "@/lib/api";
import { can } from "@/lib/operator";
import { usePrincipal } from "@/lib/use-principal";
import type { ApiProject } from "@/lib/types";

export function ProjectsConsole() {
  const { me, error: sessionError } = usePrincipal();
  const [projects, setProjects] = useState<ApiProject[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [pending, setPending] = useState(false);

  function surfaceError(err: unknown, fallback: string): string {
    if (err instanceof ApiError) return `${err.status} ${err.code}`;
    if (err instanceof Error && err.message === "Failed to fetch") return "network";
    return fallback;
  }

  async function load() {
    try {
      const rows = await apiFetch<ApiProject[]>("/v1/projects");
      setProjects(rows);
      setError(null);
    } catch (err) {
      setError(surfaceError(err, "Unable to load projects."));
      setProjects([]);
    }
  }

  useEffect(() => {
    if (me) void load();
  }, [me]);

  async function onCreate(event: FormEvent) {
    event.preventDefault();
    setPending(true);
    try {
      await apiFetch<ApiProject>("/v1/projects", {
        method: "POST",
        body: JSON.stringify({ name }),
      });
      setName("");
      await load();
    } catch (err) {
      setError(surfaceError(err, "Unable to create project."));
    } finally {
      setPending(false);
    }
  }

  const canCreate = can(me?.role, "project:create");

  return (
    <div className="min-h-screen">
      <OperatorNav email={me?.email} role={me?.role} />
      <main className="mx-auto flex max-w-4xl flex-col gap-5 px-4 py-6">
        <header>
          <h1 className="text-xl font-semibold tracking-tight">Projects</h1>
          <p className="text-sm text-muted-foreground">Tenant-scoped workspaces. Open a project to operate findings.</p>
        </header>
        {sessionError || error ? <p className="text-sm text-destructive">{sessionError ?? error}</p> : null}
        {canCreate ? (
          <form className="flex flex-wrap items-end gap-2" onSubmit={(event) => void onCreate(event)}>
            <div className="space-y-1">
              <Label htmlFor="project-name">Name</Label>
              <Input
                id="project-name"
                required
                value={name}
                onChange={(event) => setName(event.target.value)}
                className="h-9 w-64"
              />
            </div>
            <Button type="submit" size="sm" disabled={pending}>
              {pending ? "Creating…" : "Create"}
            </Button>
          </form>
        ) : null}
        <div className="grid gap-2">
          {(projects ?? []).map((project) => (
            <Link key={project.id} href={`/projects/${project.id}`}>
              <Card className="transition hover:border-primary/50">
                <CardHeader className="p-4">
                  <CardTitle className="text-base">{project.name}</CardTitle>
                  <CardDescription>{project.description ?? project.status}</CardDescription>
                </CardHeader>
                <CardContent className="p-4 pt-0">
                  <p className="font-mono text-xs text-muted-foreground">{project.id}</p>
                </CardContent>
              </Card>
            </Link>
          ))}
          {projects?.length === 0 && !error ? (
            <p className="text-sm text-muted-foreground">No projects yet.</p>
          ) : null}
        </div>
      </main>
    </div>
  );
}
