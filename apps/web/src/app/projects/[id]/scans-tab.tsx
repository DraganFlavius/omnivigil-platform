"use client";

import { useEffect, useState } from "react";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { apiFetch } from "@/lib/api";
import { operatorError } from "@/lib/operator";
import type { ApiScan, Paginated, WorkerMeta } from "@/lib/types";
import type { UserRole } from "@omnivigil/core";

export const WORKER_DOWN_BANNER = "Worker is not running. Scans will stay queued.";

const ACTIVE = new Set(["queued", "running"]);

export function failedScanErrorLine(scan: {
  status: string;
  errorCode?: string | null;
  errorMessage?: string | null;
}): string {
  if (scan.status !== "failed") return "";
  const code = scan.errorCode?.trim();
  const message = (scan.errorMessage || "failed").trim();
  return code ? `${code}: ${message}` : message;
}

function iso(value: string | Date | null | undefined): string {
  if (!value) return "—";
  return typeof value === "string" ? value : new Date(value).toISOString();
}

export function WorkerDownBanner({ alive }: { alive: boolean }) {
  if (alive) return null;
  return (
    <p className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm text-destructive" role="status">
      {WORKER_DOWN_BANNER}
    </p>
  );
}

export function ScansTab({ projectId, role: _role }: { projectId: string; role?: UserRole }) {
  const [scans, setScans] = useState<ApiScan[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [workerAlive, setWorkerAlive] = useState<boolean | null>(null);

  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    async function tick() {
      try {
        const [data, worker] = await Promise.all([
          apiFetch<Paginated<ApiScan> | ApiScan[]>(`/v1/scans?projectId=${projectId}&pageSize=50`),
          apiFetch<WorkerMeta>("/v1/meta/worker"),
        ]);
        if (cancelled) return;
        const rows = Array.isArray(data) ? data : data.items;
        setScans(rows);
        setWorkerAlive(worker.alive);
        setError(null);
        if (rows.some((scan) => ACTIVE.has(scan.status))) {
          timer = setTimeout(() => void tick(), 3000);
        }
      } catch (err) {
        if (cancelled) return;
        setError(operatorError(err, "Unable to load scans."));
        timer = setTimeout(() => void tick(), 3000);
      }
    }

    void tick();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [projectId]);

  return (
    <div className="space-y-3">
      {workerAlive === false ? <WorkerDownBanner alive={false} /> : null}
      {error ? <p className="text-sm text-destructive">{error}</p> : null}
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Id</TableHead>
            <TableHead>Engine</TableHead>
            <TableHead>Status</TableHead>
            <TableHead>Attempts</TableHead>
            <TableHead>Started</TableHead>
            <TableHead>Error</TableHead>
            <TableHead>Created</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {scans.map((scan) => (
            <TableRow key={scan.id}>
              <TableCell>
                <code className="text-xs">{scan.id.slice(0, 8)}…</code>
              </TableCell>
              <TableCell>{scan.engine}</TableCell>
              <TableCell>{scan.status}</TableCell>
              <TableCell>{scan.attempts}</TableCell>
              <TableCell className="text-xs text-muted-foreground">{iso(scan.startedAt)}</TableCell>
              <TableCell className="text-xs text-destructive">
                {scan.status === "failed" ? (
                  <span className="block text-destructive">{failedScanErrorLine(scan)}</span>
                ) : (
                  ""
                )}
              </TableCell>
              <TableCell className="text-xs text-muted-foreground">{iso(scan.createdAt)}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}
