"use client";

import { FormEvent, useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { apiFetch } from "@/lib/api";
import { can, operatorError } from "@/lib/operator";
import type { ApiWatch } from "@/lib/types";
import type { UserRole, WatchCadence } from "@omnivigil/core";

const CADENCES: WatchCadence[] = ["hourly", "daily", "weekly"];

export function WatchTab({ projectId, role }: { projectId: string; role?: UserRole }) {
  const [watches, setWatches] = useState<ApiWatch[]>([]);
  const [cadence, setCadence] = useState<WatchCadence>("daily");
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const canManage = can(role, "scan:create");

  async function load() {
    try {
      const rows = await apiFetch<ApiWatch[]>("/v1/watches");
      setWatches(rows.filter((row) => row.projectId === projectId));
      setError(null);
    } catch (err) {
      setError(operatorError(err, "Unable to load watches."));
    }
  }

  useEffect(() => {
    void load();
  }, [projectId]);

  async function onCreate(event: FormEvent) {
    event.preventDefault();
    setPending(true);
    try {
      await apiFetch("/v1/watches", {
        method: "POST",
        body: JSON.stringify({ projectId, cadence }),
      });
      await load();
    } catch (err) {
      setError(operatorError(err, "Unable to create watch."));
    } finally {
      setPending(false);
    }
  }

  async function disable(id: string) {
    setPending(true);
    try {
      await apiFetch(`/v1/watches/${id}`, { method: "DELETE" });
      await load();
    } catch (err) {
      setError(operatorError(err, "Unable to disable watch."));
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="space-y-3">
      {error ? <p className="text-sm text-destructive">{error}</p> : null}
      {canManage ? (
        <form className="flex flex-wrap items-end gap-2" onSubmit={(event) => void onCreate(event)}>
          <select
            className="h-9 rounded-md border border-input bg-background px-2 text-sm"
            value={cadence}
            onChange={(event) => setCadence(event.target.value as WatchCadence)}
          >
            {CADENCES.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
          <Button type="submit" size="sm" disabled={pending}>
            Add watch
          </Button>
        </form>
      ) : null}
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Cadence</TableHead>
            <TableHead>nextRunAt</TableHead>
            <TableHead>lastStatus</TableHead>
            <TableHead />
          </TableRow>
        </TableHeader>
        <TableBody>
          {watches.map((watch) => (
            <TableRow key={watch.id}>
              <TableCell>{watch.cadence}</TableCell>
              <TableCell className="text-xs">
                {typeof watch.nextRunAt === "string" ? watch.nextRunAt : new Date(watch.nextRunAt).toISOString()}
              </TableCell>
              <TableCell className="text-xs">{watch.lastStatus ?? "—"}</TableCell>
              <TableCell>
                {canManage && !watch.disabledAt ? (
                  <Button size="sm" variant="outline" disabled={pending} onClick={() => void disable(watch.id)}>
                    Disable
                  </Button>
                ) : watch.disabledAt ? (
                  <span className="text-xs text-muted-foreground">disabled</span>
                ) : null}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}
