"use client";

import { FormEvent, useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { apiFetch } from "@/lib/api";
import { can, operatorError, webhookSecret } from "@/lib/operator";
import type { ApiDestination } from "@/lib/types";
import type { UserRole } from "@omnivigil/core";

export function DestinationsTab({ role }: { role?: UserRole }) {
  const [rows, setRows] = useState<ApiDestination[]>([]);
  const [url, setUrl] = useState("https://hooks.example.com/ov");
  const [email, setEmail] = useState("");
  const [banner, setBanner] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const canManage = can(role, "webhook:manage");

  async function load() {
    try {
      const list = await apiFetch<ApiDestination[]>("/v1/destinations");
      setRows(list);
      setError(null);
    } catch (err) {
      setError(operatorError(err, "Unable to load destinations."));
    }
  }

  useEffect(() => {
    if (canManage) void load();
  }, [canManage]);

  async function onCreateWebhook(event: FormEvent) {
    event.preventDefault();
    setPending(true);
    try {
      const created = await apiFetch<ApiDestination & { secret?: string }>("/v1/destinations", {
        method: "POST",
        body: JSON.stringify({ type: "webhook", url, secret: webhookSecret() }),
      });
      if (created.secret) setBanner(created.secret);
      await load();
    } catch (err) {
      setError(operatorError(err, "Unable to create destination."));
    } finally {
      setPending(false);
    }
  }

  async function onCreateEmail(event: FormEvent) {
    event.preventDefault();
    setPending(true);
    try {
      await apiFetch<ApiDestination>("/v1/destinations", {
        method: "POST",
        body: JSON.stringify({ type: "email", address: email }),
      });
      setEmail("");
      await load();
    } catch (err) {
      setError(operatorError(err, "Unable to create email destination."));
    } finally {
      setPending(false);
    }
  }

  async function disable(id: string) {
    setPending(true);
    try {
      await apiFetch(`/v1/destinations/${id}`, { method: "DELETE" });
      await load();
    } catch (err) {
      setError(operatorError(err, "Unable to disable destination."));
    } finally {
      setPending(false);
    }
  }

  if (!canManage) {
    return <p className="text-sm text-muted-foreground">Destinations are owner/admin only.</p>;
  }

  return (
    <div className="space-y-3">
      {error ? <p className="text-sm text-destructive">{error}</p> : null}
      {banner ? (
        <div className="flex items-start justify-between gap-2 rounded-md border border-border bg-muted/40 p-3">
          <p className="text-xs">
            Raw secret (shown once): <code>{banner}</code>
          </p>
          <Button size="sm" variant="ghost" onClick={() => setBanner(null)}>
            Dismiss
          </Button>
        </div>
      ) : null}
      <form className="flex flex-wrap items-end gap-2" onSubmit={(event) => void onCreateWebhook(event)}>
        <div className="space-y-1">
          <Label htmlFor="hook-url">HTTPS URL</Label>
          <Input id="hook-url" required value={url} onChange={(event) => setUrl(event.target.value)} className="h-9 w-80" />
        </div>
        <Button type="submit" size="sm" disabled={pending}>
          Add webhook
        </Button>
      </form>
      <form className="flex flex-wrap items-end gap-2" onSubmit={(event) => void onCreateEmail(event)}>
        <div className="space-y-1">
          <Label htmlFor="digest-email">Digest email</Label>
          <Input
            id="digest-email"
            type="email"
            required
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            className="h-9 w-80"
          />
        </div>
        <Button type="submit" size="sm" disabled={pending}>
          Add email
        </Button>
      </form>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Type</TableHead>
            <TableHead>Target</TableHead>
            <TableHead>keyPrefix</TableHead>
            <TableHead />
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((row) => (
            <TableRow key={row.id}>
              <TableCell className="text-xs">{row.type}</TableCell>
              <TableCell className="text-xs">{row.url}</TableCell>
              <TableCell>
                <code className="text-xs">{row.keyPrefix}</code>
              </TableCell>
              <TableCell>
                {!row.disabledAt ? (
                  <Button size="sm" variant="outline" disabled={pending} onClick={() => void disable(row.id)}>
                    Disable
                  </Button>
                ) : (
                  <span className="text-xs text-muted-foreground">disabled</span>
                )}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}
