"use client";

import { FormEvent, useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { apiFetch } from "@/lib/api";
import { can, operatorError } from "@/lib/operator";
import type { UserRole } from "@omnivigil/core";

interface AuditExport {
  items: Array<{
    id: string;
    tenantId: string;
    action: string;
    entityType: string;
    entityId: string | null;
    createdAt: string;
  }>;
  from: string;
  to: string;
  sha256: string;
}

function defaultWindow(): { from: string; to: string } {
  const to = new Date();
  const from = new Date(to.getTime() - 7 * 24 * 60 * 60 * 1000);
  return { from: from.toISOString().slice(0, 16), to: to.toISOString().slice(0, 16) };
}

export function AuditTab({ role }: { role?: UserRole }) {
  const allowed = can(role, "audit:read");
  const initial = defaultWindow();
  const [from, setFrom] = useState(initial.from);
  const [to, setTo] = useState(initial.to);
  const [page, setPage] = useState<AuditExport | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function onExport(event: FormEvent) {
    event.preventDefault();
    const start = new Date(from);
    const end = new Date(to);
    if (end.getTime() - start.getTime() > 90 * 24 * 60 * 60 * 1000) {
      setError("Window must be at most 90 days.");
      return;
    }
    try {
      const query = new URLSearchParams({
        from: start.toISOString(),
        to: end.toISOString(),
      });
      const exported = await apiFetch<AuditExport>(`/v1/audit/export?${query.toString()}`);
      setPage(exported);
      setError(null);
    } catch (err) {
      setPage({ items: [], from: start.toISOString(), to: end.toISOString(), sha256: "" });
      setError(operatorError(err, "Unable to export audit log."));
    }
  }

  if (!allowed) {
    return (
      <p className="text-sm text-muted-foreground">
        403 — audit export is owner/admin only. No events are shown.
      </p>
    );
  }

  return (
    <div className="space-y-3">
      {error ? <p className="text-sm text-destructive">{error}</p> : null}
      <form className="flex flex-wrap items-end gap-2" onSubmit={(event) => void onExport(event)}>
        <div className="space-y-1">
          <Label htmlFor="audit-from">From</Label>
          <Input id="audit-from" type="datetime-local" value={from} onChange={(event) => setFrom(event.target.value)} className="h-9" />
        </div>
        <div className="space-y-1">
          <Label htmlFor="audit-to">To</Label>
          <Input id="audit-to" type="datetime-local" value={to} onChange={(event) => setTo(event.target.value)} className="h-9" />
        </div>
        <Button type="submit" size="sm">
          Export
        </Button>
      </form>
      {page ? (
        <>
          <p className="font-mono text-xs text-muted-foreground">sha256 {page.sha256 || "—"}</p>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>When</TableHead>
                <TableHead>Action</TableHead>
                <TableHead>Entity</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {page.items.map((item) => (
                <TableRow key={item.id}>
                  <TableCell className="text-xs">{item.createdAt}</TableCell>
                  <TableCell className="text-xs">{item.action}</TableCell>
                  <TableCell className="text-xs">
                    {item.entityType}
                    {item.entityId ? ` ${item.entityId.slice(0, 8)}` : ""}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </>
      ) : null}
    </div>
  );
}
