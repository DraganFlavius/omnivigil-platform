"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useEffect, useState } from "react";
import { OperatorNav } from "@/components/operator-nav";
import { apiFetch } from "@/lib/api";
import { can, OPERATOR_TAGLINE, operatorError } from "@/lib/operator";
import { usePrincipal } from "@/lib/use-principal";
import type { ApiProject, MetaFlags } from "@/lib/types";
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
type DemoPack = "solidity-reentrancy" | "js-xss";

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
  const [allowUnverified, setAllowUnverified] = useState(false);
  const [demoPending, setDemoPending] = useState(false);

  useEffect(() => {
    void apiFetch<ApiProject>(`/v1/projects/${projectId}`)
      .then(setProject)
      .catch((err) => setError(operatorError(err, "Unable to load project.")));
  }, [projectId]);

  useEffect(() => {
    void apiFetch<MetaFlags>("/v1/meta/flags")
      .then((flags) => setAllowUnverified(flags.allowUnverifiedAssets === true))
      .catch(() => setAllowUnverified(false));
  }, []);

  function setTab(next: Tab) {
    router.replace(`/projects/${projectId}?tab=${next}`);
  }

  async function runDemoScan(pack: DemoPack) {
    setDemoPending(true);
    setError(null);
    try {
      await apiFetch(`/v1/projects/${projectId}/demo-scan`, {
        method: "POST",
        body: JSON.stringify({ pack }),
      });
      router.replace(`/projects/${projectId}?tab=scans`);
    } catch (err) {
      setError(operatorError(err, "Unable to start demo scan."));
    } finally {
      setDemoPending(false);
    }
  }

  const showDemo = allowUnverified && can(me?.role, "scan:create");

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
          <div className="flex flex-wrap items-baseline justify-between gap-3">
            <h1 className="text-xl font-semibold tracking-tight">{project?.name ?? "Project"}</h1>
            {showDemo ? (
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                <span>Run demo scan</span>
                <button
                  type="button"
                  className="rounded border border-border px-2 py-1 hover:text-foreground disabled:opacity-50"
                  disabled={demoPending}
                  onClick={() => void runDemoScan("solidity-reentrancy")}
                >
                  solidity-reentrancy
                </button>
                <button
                  type="button"
                  className="rounded border border-border px-2 py-1 hover:text-foreground disabled:opacity-50"
                  disabled={demoPending}
                  onClick={() => void runDemoScan("js-xss")}
                >
                  js-xss
                </button>
              </div>
            ) : null}
          </div>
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
