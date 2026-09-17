"use client";

import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { apiFetch } from "@/lib/api";
import { apiBaseUrl } from "@/lib/api-base";
import { getToken } from "@/lib/session";

interface Project {
  id: string;
  name: string;
}

interface EvidencePack {
  id: string;
  title: string;
  sha256: string;
  byteLength: number;
  createdAt: string;
  frameworks: string[];
}

export default function TenantCompliancePage() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [packs, setPacks] = useState<EvidencePack[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const api = apiBaseUrl();

  useEffect(() => {
    const token = getToken();
    if (!token) {
      setError("Sign in to export evidence packs.");
      return;
    }
    Promise.all([
      apiFetch<Project[]>("/v1/projects", { token }),
      apiFetch<{ items: EvidencePack[] }>("/v1/evidence-packs", { token }),
    ])
      .then(([nextProjects, nextPacks]) => {
        setProjects(nextProjects);
        setPacks(nextPacks.items);
      })
      .catch((err: unknown) => setError(err instanceof Error ? err.message : "Unable to load compliance data."));
  }, []);

  async function createPack(projectId: string) {
    const token = getToken();
    if (!token) return;
    setBusy(true);
    try {
      await apiFetch("/v1/evidence-packs", {
        token,
        method: "POST",
        body: JSON.stringify({ projectId, frameworks: ["soc2", "iso27001"] }),
      });
      const next = await apiFetch<{ items: EvidencePack[] }>("/v1/evidence-packs", { token });
      setPacks(next.items);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Unable to create evidence pack.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="mx-auto flex max-w-6xl flex-col gap-8 px-6 py-10">
      <header>
        <h1 className="text-3xl font-semibold tracking-tight">Compliance</h1>
        <p className="text-sm text-muted-foreground">Owner-only evidence packs for SOC 2, ISO 27001, ASVS, and MiCA.</p>
      </header>
      {error ? <p className="text-sm text-destructive">{error}</p> : null}
      <Card>
        <CardHeader>
          <CardTitle>Generate pack</CardTitle>
          <CardDescription>API {api}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap gap-2">
          {projects.map((project) => (
            <Button key={project.id} disabled={busy} variant="outline" onClick={() => void createPack(project.id)}>
              {project.name}
            </Button>
          ))}
        </CardContent>
      </Card>
      <div className="grid gap-3">
        {packs.map((pack) => (
          <Card key={pack.id}>
            <CardHeader>
              <CardTitle>{pack.title}</CardTitle>
              <CardDescription>
                {pack.frameworks.join(", ")} · {pack.byteLength} bytes · {pack.sha256.slice(0, 16)}…
              </CardDescription>
            </CardHeader>
          </Card>
        ))}
      </div>
    </main>
  );
}
