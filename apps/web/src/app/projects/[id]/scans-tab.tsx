"use client";

import { useEffect, useState } from "react";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { apiFetch } from "@/lib/api";
import { operatorError } from "@/lib/operator";
import type { ApiScan, Paginated } from "@/lib/types";
import type { UserRole } from "@omnivigil/core";

export function ScansTab({ projectId, role: _role }: { projectId: string; role?: UserRole }) {
  const [scans, setScans] = useState<ApiScan[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void apiFetch<Paginated<ApiScan> | ApiScan[]>(`/v1/scans?projectId=${projectId}&pageSize=50`)
      .then((data) => setScans(Array.isArray(data) ? data : data.items))
      .catch((err) => setError(operatorError(err, "Unable to load scans.")));
  }, [projectId]);

  return (
    <div className="space-y-3">
      {error ? <p className="text-sm text-destructive">{error}</p> : null}
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Id</TableHead>
            <TableHead>Engine</TableHead>
            <TableHead>Status</TableHead>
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
              <TableCell className="text-xs text-muted-foreground">
                {typeof scan.createdAt === "string" ? scan.createdAt : new Date(scan.createdAt).toISOString()}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}
