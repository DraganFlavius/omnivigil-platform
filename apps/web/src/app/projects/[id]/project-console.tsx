"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useEffect, useState } from "react";
import { OperatorNav } from "@/components/operator-nav";
import { apiFetch } from "@/lib/api";
import { OPERATOR_TAGLINE, operatorError } from "@/lib/operator";
import { usePrincipal } from "@/lib/use-principal";
import type { ApiProject } from "@/lib/types";
import { AssetsTab } from "./assets-tab";
import { AuditTab } from "./audit-tab";
import { DestinationsTab } from "./destinations-tab";
import { FindingsTab } from "./findings-tab";
import { ReportsTab } from "./reports-tab";
import { ScansTab } from "./scans-tab";
import { WatchTab } from "./watch-tab";

const TABS = [
  "assets",
  "scans",
  "findings",
  "watch",
  "destinations",
  "reports",
  "audit",
] as const;

type Tab = (typeof TABS)[number];

function isTab(value: string | null): value is Tab {
  return TABS.includes(value as Tab);
}

export function ProjectConsole({ projectId }: { projectId: string }) {
  const { me } = usePrincipal();
  const router = useRouter();
  const search = useSearchParams();
  const tab = isTab(search.get("tab")) ? search.get("tab")! : "assets";
  const [project, setProject] = useState<ApiProject | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void apiFetch<ApiProject>(`/v1/projects/${projectId}`)
      .then(setProject)
      .catch((err) => setError(operatorError(err, "Unable to load project.")));
  }, [projectId]);

  function setTab(next: Tab) {
    router.replace(`/projects/${projectId}?tab=${next}`);
  }

  return (
    <div className="min-h-screen">
      <OperatorNav email={me?.email} role={me?.role} />
      <main className="mx-auto flex max-w-6xl flex-col gap-4 px-4 py-5">
        <header className="space-y-1">
          <p className="text-xs text-muted-foreground">
            <Link href="/projects" className="hover:text-foreground">
              Projects
            </Link>
            {project ? ` / ${project.name}` : ""}
          </p>
          <h1 className="text-xl font-semibold tracking-tight">{project?.name ?? "Project"}</h1>
          <p className="text-sm text-muted-foreground">{OPERATOR_TAGLINE}</p>
        </header>
        {error ? <p className="text-sm text-destructive">{error}</p> : null}
        <div className="flex flex-wrap gap-1 border-b border-border pb-2">
          {TABS.map((item) => (
            <button
              key={item}
              type="button"
              className={`rounded px-2 py-1 text-xs capitalize ${
                tab === item ? "bg-muted text-foreground" : "text-muted-foreground hover:text-foreground"
              }`}
              onClick={() => setTab(item)}
            >
              {item}
            </button>
          ))}
        </div>
        {tab === "assets" ? <AssetsTab projectId={projectId} role={me?.role} /> : null}
        {tab === "scans" ? <ScansTab projectId={projectId} role={me?.role} /> : null}
        {tab === "findings" ? <FindingsTab projectId={projectId} role={me?.role} /> : null}
        {tab === "watch" ? <WatchTab projectId={projectId} role={me?.role} /> : null}
        {tab === "destinations" ? <DestinationsTab role={me?.role} /> : null}
        {tab === "reports" ? <ReportsTab projectId={projectId} role={me?.role} /> : null}
        {tab === "audit" ? <AuditTab role={me?.role} /> : null}
      </main>
    </div>
  );
}
