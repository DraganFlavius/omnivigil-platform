"use client";

import { FormEvent, useEffect, useMemo, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { FINDING_STATUSES, SEVERITIES, type FindingStatus, type Severity, type UserRole } from "@omnivigil/core";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { apiFetch } from "@/lib/api";
import { can, findingParser, operatorError, truncFingerprint } from "@/lib/operator";
import type { ApiFinding, Paginated } from "@/lib/types";

const SEVERITY_VARIANT = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
  info: "info",
} as const;

export function FindingsTab({ projectId, role }: { projectId: string; role?: UserRole }) {
  const [items, setItems] = useState<ApiFinding[]>([]);
  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  const [selected, setSelected] = useState<ApiFinding | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [nextStatus, setNextStatus] = useState<FindingStatus>("false_positive");
  const [reason, setReason] = useState("");
  const [pending, setPending] = useState(false);
  const [scanStatus, setScanStatus] = useState<string | null>(null);
  const canPatch = can(role, "finding:update");
  const canAck = role === "owner" || role === "admin";

  async function load() {
    const params = new URLSearchParams({ projectId, pageSize: "50" });
    if (status) params.set("status", status);
    if (severity) params.set("severity", severity);
    try {
      const page = await apiFetch<Paginated<ApiFinding>>(`/v1/findings?${params.toString()}`);
      setItems(page.items);
      setError(null);
    } catch (err) {
      setError(operatorError(err, "Unable to load findings."));
    }
    try {
      const scans = await apiFetch<{ items?: Array<{ status: string }> } | Array<{ status: string }>>(
        `/v1/scans?projectId=${projectId}&pageSize=1`,
      );
      const latest = Array.isArray(scans) ? scans[0] : scans.items?.[0];
      setScanStatus(latest?.status ?? null);
    } catch {
      /* findings list remains the source of truth */
    }
  }

  useEffect(() => {
    void load();
    const timer = setInterval(() => void load(), 4000);
    return () => clearInterval(timer);
  }, [projectId, status, severity]);

  const openSelected = useMemo(
    () => items.find((row) => row.id === selected?.id) ?? selected,
    [items, selected],
  );

  async function patchStatus(event: FormEvent) {
    event.preventDefault();
    if (!openSelected) return;
    setPending(true);
    try {
      const updated = await apiFetch<ApiFinding>(`/v1/findings/${openSelected.id}`, {
        method: "PATCH",
        body: JSON.stringify({ status: nextStatus, reason: reason.trim() || undefined }),
      });
      setSelected(updated);
      await load();
    } catch (err) {
      setError(operatorError(err, "Unable to update status."));
    } finally {
      setPending(false);
    }
  }

  async function ack() {
    if (!openSelected) return;
    setPending(true);
    try {
      const updated = await apiFetch<ApiFinding>(`/v1/findings/${openSelected.id}/ack`, {
        method: "POST",
        body: JSON.stringify({}),
      });
      setSelected(updated);
      await load();
    } catch (err) {
      setError(operatorError(err, "Unable to acknowledge finding."));
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_20rem]">
      <div className="space-y-3">
        {error ? <p className="text-sm text-destructive">{error}</p> : null}
        <div className="flex flex-wrap gap-2">
          <select
            className="h-8 rounded-md border border-input bg-background px-2 text-xs"
            value={status}
            onChange={(event) => setStatus(event.target.value)}
          >
            <option value="">all statuses</option>
            {FINDING_STATUSES.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
          <select
            className="h-8 rounded-md border border-input bg-background px-2 text-xs"
            value={severity}
            onChange={(event) => setSeverity(event.target.value)}
          >
            <option value="">all severities</option>
            {SEVERITIES.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
        </div>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Sev</TableHead>
              <TableHead>Detector</TableHead>
              <TableHead>Fingerprint</TableHead>
              <TableHead>Status</TableHead>
              <TableHead>Conf</TableHead>
              <TableHead>Parser</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {items.length === 0 ? (
              <TableRow>
                <TableCell colSpan={6} className="text-sm text-muted-foreground">
                  {scanStatus === "completed"
                    ? "0 findings, scan completed"
                    : scanStatus === "failed"
                      ? "0 findings, scan failed"
                      : scanStatus === "queued" || scanStatus === "running"
                        ? "Scan in progress…"
                        : "No findings yet."}
                </TableCell>
              </TableRow>
            ) : null}
            {items.map((finding) => (
              <TableRow
                key={finding.id}
                className="cursor-pointer"
                onClick={() => {
                  setSelected(finding);
                  setNextStatus("false_positive");
                  setReason("");
                }}
              >
                <TableCell>
                  <Badge variant={SEVERITY_VARIANT[finding.severity as Severity] ?? "info"}>{finding.severity}</Badge>
                </TableCell>
                <TableCell className="text-xs">{finding.detectorId}</TableCell>
                <TableCell>
                  <code className="text-xs">{truncFingerprint(finding.fingerprint)}</code>
                </TableCell>
                <TableCell className="text-xs">{finding.status}</TableCell>
                <TableCell className="text-xs">{finding.confidence}</TableCell>
                <TableCell className="text-xs">{findingParser(finding)}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
      <aside className="space-y-3 rounded-md border border-border p-3">
        {openSelected ? (
          <>
            <h2 className="text-sm font-semibold">{openSelected.title}</h2>
            <p className="text-xs text-muted-foreground">{openSelected.recommendation}</p>
            {canPatch ? (
              <form className="space-y-2" onSubmit={(event) => void patchStatus(event)}>
                <select
                  className="h-8 w-full rounded-md border border-input bg-background px-2 text-xs"
                  value={nextStatus}
                  onChange={(event) => setNextStatus(event.target.value as FindingStatus)}
                >
                  {FINDING_STATUSES.map((value) => (
                    <option key={value} value={value}>
                      {value}
                    </option>
                  ))}
                </select>
                <textarea
                  className="h-16 w-full rounded-md border border-input bg-background px-2 py-1 text-xs"
                  placeholder="Reason (required when leaving open)"
                  value={reason}
                  onChange={(event) => setReason(event.target.value)}
                />
                <Button type="submit" size="sm" disabled={pending}>
                  Update status
                </Button>
              </form>
            ) : null}
            {canAck ? (
              <Button size="sm" variant="outline" disabled={pending} onClick={() => void ack()}>
                Acknowledge
              </Button>
            ) : null}
          </>
        ) : (
          <p className="text-xs text-muted-foreground">Select a finding.</p>
        )}
      </aside>
    </div>
  );
}
