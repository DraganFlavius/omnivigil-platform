"use client";

import { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { AppNav } from "@/components/app-nav";
import { FindingDetailView } from "@/components/finding-detail-view";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { apiFetch } from "@/lib/api";
import { getToken } from "@/lib/session";
import type { ApiAttackPath, ApiFinding } from "@/lib/types";

export default function FindingDetailPage() {
  const params = useParams<{ id: string }>();
  const [finding, setFinding] = useState<ApiFinding | null>(null);
  const [paths, setPaths] = useState<ApiAttackPath[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const token = getToken();
    if (!token) {
      setError("Sign in to view this finding.");
      return;
    }
    Promise.all([
      apiFetch<ApiFinding>(`/v1/findings/${params.id}`, { token }),
      apiFetch<ApiAttackPath[]>("/v1/attack-paths", { token }).catch(() => [] as ApiAttackPath[]),
    ])
      .then(([nextFinding, nextPaths]) => {
        setFinding(nextFinding);
        setPaths(nextPaths);
      })
      .catch((err: unknown) => setError(err instanceof Error ? err.message : "Unable to load finding."));
  }, [params.id]);

  return (
    <div className="min-h-screen">
      <AppNav />
      <main className="mx-auto flex max-w-4xl flex-col gap-6 px-6 py-10">
        {error ? (
          <Card>
            <CardHeader>
              <CardTitle>Finding unavailable</CardTitle>
              <CardDescription>{error}</CardDescription>
            </CardHeader>
          </Card>
        ) : null}
        {finding ? <FindingDetailView finding={finding} attackPaths={paths} /> : null}
      </main>
    </div>
  );
}
