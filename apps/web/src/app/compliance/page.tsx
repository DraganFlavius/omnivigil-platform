"use client";

import { useEffect, useState } from "react";
import { AppNav } from "@/components/app-nav";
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

export default function CompliancePage() {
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
      .then(([p, e]) => {
        setProjects(p ?? []);
        setPacks(e.items ?? []);
      })
      .catch((err: unknown) => setError(err instanceof Error ? err.message : "Unable to load compliance."));
  }, []);

  async function exportPack(projectId: string) {
    const token = getToken();
    if (!token) return;
    setBusy(true);
    try {
      const pack = await apiFetch<EvidencePack>("/v1/evidence-packs", {
        token,
        method: "POST",
        body: JSON.stringify({ projectId }),
      });
      setPacks((current) => [pack, ...current]);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Unable to export evidence pack.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-screen">
      <AppNav />
      <main className="mx-auto flex max-w-5xl flex-col gap-8 px-6 py-10">
        <header>
          <h1 className="text-3xl font-semibold tracking-tight">Compliance</h1>
          <p className="text-sm text-muted-foreground">
            Signed evidence packs for SOC 2 Type II, ISO/IEC 27001:2022, OWASP ASVS 4.0, and MiCA. Owner and auditor
            only.
          </p>
        </header>
        {error ? (
          <Card>
            <CardHeader>
              <CardTitle>Compliance unavailable</CardTitle>
              <CardDescription>{error}</CardDescription>
            </CardHeader>
          </Card>
        ) : null}
        <Card>
          <CardHeader>
            <CardTitle>Export evidence pack</CardTitle>
            <CardDescription>ZIP contains signed JSON, PDF, mapping matrix, and audit log.</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-wrap gap-2">
            {projects.map((project) => (
              <Button key={project.id} disabled={busy} onClick={() => void exportPack(project.id)}>
                Export {project.name}
              </Button>
            ))}
          </CardContent>
        </Card>
        <div className="grid gap-3">
          {packs.map((pack) => (
            <Card key={pack.id}>
              <CardHeader>
                <CardTitle className="text-base">{pack.title}</CardTitle>
                <CardDescription>
                  {pack.frameworks.join(", ")} · {pack.byteLength} bytes · sha256 {pack.sha256.slice(0, 16)}…
                </CardDescription>
              </CardHeader>
              <CardContent>
                <a
                  className="text-sm text-primary underline"
                  href={`${api}/v1/evidence-packs/${pack.id}/download`}
                  onClick={(event) => {
                    event.preventDefault();
                    const token = getToken();
                    if (!token) return;
                    void fetch(`${api}/v1/evidence-packs/${pack.id}/download`, {
                      headers: { Authorization: `Bearer ${token}` },
                    })
                      .then((res) => res.blob())
                      .then((blob) => {
                        const url = URL.createObjectURL(blob);
                        const a = document.createElement("a");
                        a.href = url;
                        a.download = `omnivigil-evidence-${pack.id.slice(0, 8)}.zip`;
                        a.click();
                        URL.revokeObjectURL(url);
                      });
                  }}
                >
                  Download ZIP
                </a>
              </CardContent>
            </Card>
          ))}
        </div>
      </main>
    </div>
  );
}
