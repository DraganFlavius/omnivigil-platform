"use client";

import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { apiFetch, ApiError } from "@/lib/api";
import { apiBaseUrl } from "@/lib/api-base";
import { csrfToken } from "@/lib/session";
import { can, operatorError } from "@/lib/operator";
import type { ApiScan, Paginated } from "@/lib/types";
import type { Report, UserRole } from "@omnivigil/core";

export function ReportsTab({ projectId, role }: { projectId: string; role?: UserRole }) {
  const [reports, setReports] = useState<Report[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const canCreate = can(role, "report:create");

  async function load() {
    try {
      const page = await apiFetch<{ items: Report[] }>(`/v1/reports?projectId=${projectId}`);
      setReports(page.items);
      setError(null);
    } catch (err) {
      setError(operatorError(err, "Unable to load reports."));
    }
  }

  useEffect(() => {
    void load();
  }, [projectId]);

  async function lastCompletedScanId(): Promise<string | null> {
    const data = await apiFetch<Paginated<ApiScan> | ApiScan[]>(`/v1/scans?projectId=${projectId}&pageSize=50`);
    const items = Array.isArray(data) ? data : data.items;
    const done = items
      .filter((scan) => scan.status === "completed")
      .sort((a, b) =>
        String(b.completedAt ?? b.createdAt).localeCompare(String(a.completedAt ?? a.createdAt)),
      );
    return done[0]?.id ?? null;
  }

  async function createPack() {
    setPending(true);
    try {
      const scanId = await lastCompletedScanId();
      if (!scanId) throw new Error("No completed scan in this project.");
      await apiFetch("/v1/reports", {
        method: "POST",
        body: JSON.stringify({ projectId, scanId, format: "sarif", title: "SARIF evidence" }),
      });
      await apiFetch("/v1/reports", {
        method: "POST",
        body: JSON.stringify({ projectId, scanId, format: "evidence_json", title: "JSON evidence" }),
      });
      await load();
    } catch (err) {
      setError(operatorError(err, "Unable to create reports."));
    } finally {
      setPending(false);
    }
  }

  async function download(id: string) {
    try {
      const csrf = csrfToken();
      const response = await fetch(`${apiBaseUrl()}/v1/reports/${id}/download`, {
        credentials: "include",
        headers: csrf ? { "X-Omnivigil-CSRF": csrf } : {},
      });
      if (!response.ok) {
        throw new ApiError(response.status, "internal", response.statusText);
      }
      const blob = await response.blob();
      const href = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = href;
      anchor.download = `report-${id}`;
      anchor.click();
      URL.revokeObjectURL(href);
    } catch (err) {
      setError(operatorError(err, "Unable to download report."));
    }
  }

  return (
    <div className="space-y-3">
      {error ? <p className="text-sm text-destructive">{error}</p> : null}
      {canCreate ? (
        <Button size="sm" disabled={pending} onClick={() => void createPack()}>
          Create SARIF + evidence_json
        </Button>
      ) : null}
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Title</TableHead>
            <TableHead>Format</TableHead>
            <TableHead />
          </TableRow>
        </TableHeader>
        <TableBody>
          {reports.map((report) => (
            <TableRow key={report.id}>
              <TableCell>{report.title}</TableCell>
              <TableCell className="text-xs">{report.format}</TableCell>
              <TableCell>
                <Button size="sm" variant="outline" onClick={() => void download(report.id)}>
                  Download
                </Button>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}
