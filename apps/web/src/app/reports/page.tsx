"use client";

import { useEffect, useState } from "react";
import { AppNav } from "@/components/app-nav";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { apiFetch } from "@/lib/api";
import { apiBaseUrl } from "@/lib/api-base";
import { getToken } from "@/lib/session";

interface Report {
  id: string;
  title: string;
  summary: string | null;
  format: string;
  status: string;
  createdAt: string;
}

interface ReportPage {
  items: Report[];
  total: number;
}

export default function ReportsPage() {
  const [page, setPage] = useState<ReportPage | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const token = getToken();
    if (!token) {
      setError("Sign in to list reports.");
      return;
    }
    apiFetch<ReportPage>("/v1/reports", { token })
      .then(setPage)
      .catch((err: unknown) => setError(err instanceof Error ? err.message : "Unable to load reports."));
  }, []);

  async function download(id: string) {
    const token = getToken();
    if (!token) return;
    const response = await fetch(`${apiBaseUrl()}/v1/reports/${id}/download`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!response.ok) {
      setError("Download failed.");
      return;
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `omnivigil-report-${id}`;
    anchor.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="min-h-screen">
      <AppNav />
      <main className="mx-auto flex max-w-6xl flex-col gap-8 px-6 py-10">
        <header>
          <h1 className="text-3xl font-semibold tracking-tight">Reports</h1>
          <p className="text-sm text-muted-foreground">
            Markdown, JSON, CSV, SARIF, and Fortune-500 PDF (executive summary, deep-dive, remediation roadmap).
          </p>
        </header>
        {error ? (
          <Card>
            <CardHeader>
              <CardTitle>Reports unavailable</CardTitle>
              <CardDescription>{error}</CardDescription>
            </CardHeader>
          </Card>
        ) : null}
        <div className="grid gap-3">
          {(page?.items ?? []).map((report) => (
            <Card key={report.id}>
              <CardHeader>
                <CardTitle>{report.title}</CardTitle>
                <CardDescription>
                  {report.format} · {report.status} · {new Date(report.createdAt).toLocaleString()}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex items-center justify-between gap-4">
                <p className="text-sm text-muted-foreground">{report.summary}</p>
                <Button type="button" variant="outline" onClick={() => void download(report.id)}>
                  Download
                </Button>
              </CardContent>
            </Card>
          ))}
        </div>
      </main>
    </div>
  );
}
