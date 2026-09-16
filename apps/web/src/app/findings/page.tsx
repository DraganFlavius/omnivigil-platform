"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { AppNav } from "@/components/app-nav";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { apiFetch } from "@/lib/api";
import { getToken } from "@/lib/session";

interface Finding {
  id: string;
  title: string;
  severity: string;
  priorityScore: number;
  ownerAction: string;
  status: string;
  assetId: string;
}

interface FindingPage {
  items: Finding[];
  total: number;
}

export default function FindingsPage() {
  const [page, setPage] = useState<FindingPage | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const token = getToken();
    if (!token) {
      setError("Sign in to list findings.");
      return;
    }
    apiFetch<FindingPage>("/v1/findings?pageSize=50", { token })
      .then(setPage)
      .catch((err: unknown) => setError(err instanceof Error ? err.message : "Unable to load findings."));
  }, []);

  return (
    <div className="min-h-screen">
      <AppNav />
      <main className="mx-auto flex max-w-6xl flex-col gap-8 px-6 py-10">
        <header>
          <h1 className="text-3xl font-semibold tracking-tight">Findings</h1>
          <p className="text-sm text-muted-foreground">
            Ranked by priority = exploitability × impact × asset criticality. Each record includes an owner action.
          </p>
        </header>
        {error ? (
          <Card>
            <CardHeader>
              <CardTitle>Findings unavailable</CardTitle>
              <CardDescription>{error}</CardDescription>
            </CardHeader>
          </Card>
        ) : null}
        <div className="grid gap-3">
          {(page?.items ?? []).map((finding) => (
            <Link key={finding.id} href={`/findings/${finding.id}`}>
              <Card className="transition hover:border-primary/60">
                <CardHeader>
                  <CardTitle className="text-base">{finding.title}</CardTitle>
                  <CardDescription>
                    {finding.severity} · priority {finding.priorityScore}/100 · {finding.status}
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <p className="text-sm text-muted-foreground">{finding.ownerAction}</p>
                </CardContent>
              </Card>
            </Link>
          ))}
        </div>
      </main>
    </div>
  );
}
