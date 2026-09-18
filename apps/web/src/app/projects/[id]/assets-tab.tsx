"use client";

import { FormEvent, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { apiFetch } from "@/lib/api";
import { can, operatorError } from "@/lib/operator";
import type { ApiAsset } from "@/lib/types";
import type { UserRole } from "@omnivigil/core";

export function AssetsTab({ projectId, role }: { projectId: string; role?: UserRole }) {
  const router = useRouter();
  const [assets, setAssets] = useState<ApiAsset[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [kind, setKind] = useState<"contract" | "web_app">("contract");
  const [name, setName] = useState("");
  const [chainId, setChainId] = useState("1");
  const [address, setAddress] = useState("");
  const [baseUrl, setBaseUrl] = useState("https://app.example.com");
  const [pending, setPending] = useState(false);
  const canCreate = can(role, "asset:create");
  const canScan = can(role, "scan:create");

  async function load() {
    try {
      const rows = await apiFetch<ApiAsset[]>(`/v1/projects/${projectId}/assets`);
      setAssets(rows);
      setError(null);
    } catch (err) {
      setError(operatorError(err, "Unable to load assets."));
    }
  }

  useEffect(() => {
    void load();
  }, [projectId]);

  async function onCreate(event: FormEvent) {
    event.preventDefault();
    setPending(true);
    try {
      const body =
        kind === "contract"
          ? {
              name,
              type: "contract",
              config: { chainId: Number(chainId), address },
            }
          : {
              name,
              type: "web_app",
              config: { baseUrl, environment: "production" },
            };
      await apiFetch(`/v1/projects/${projectId}/assets`, { method: "POST", body: JSON.stringify(body) });
      setName("");
      setAddress("");
      await load();
    } catch (err) {
      setError(operatorError(err, "Unable to create asset."));
    } finally {
      setPending(false);
    }
  }

  async function startScan(assetId: string) {
    setPending(true);
    try {
      await apiFetch("/v1/scans", {
        method: "POST",
        body: JSON.stringify({ projectId, assetId, engine: "orchestrated" }),
      });
      setError(null);
    } catch (err) {
      setError(operatorError(err, "Unable to start scan."));
    } finally {
      setPending(false);
    }
  }

  async function scanDashboardSources(assetId: string) {
    setPending(true);
    try {
      await apiFetch(`/v1/projects/${projectId}/assets/${assetId}/import-github`, {
        method: "POST",
        body: JSON.stringify({ ref: "main" }),
      });
      setError(null);
      router.replace(`/projects/${projectId}?tab=scans`);
    } catch (err) {
      setError(operatorError(err, "Unable to import dashboard sources."));
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="space-y-4">
      {error ? <p className="text-sm text-destructive">{error}</p> : null}
      {canCreate ? (
        <form className="flex flex-wrap items-end gap-2" onSubmit={(event) => void onCreate(event)}>
          <div className="space-y-1">
            <Label>Type</Label>
            <select
              className="h-9 rounded-md border border-input bg-background px-2 text-sm"
              value={kind}
              onChange={(event) => setKind(event.target.value as "contract" | "web_app")}
            >
              <option value="contract">contract</option>
              <option value="web_app">web_app</option>
            </select>
          </div>
          <div className="space-y-1">
            <Label htmlFor="asset-name">Name</Label>
            <Input id="asset-name" required value={name} onChange={(event) => setName(event.target.value)} className="h-9 w-40" />
          </div>
          {kind === "contract" ? (
            <>
              <div className="space-y-1">
                <Label htmlFor="chain-id">chainId</Label>
                <Input id="chain-id" required value={chainId} onChange={(event) => setChainId(event.target.value)} className="h-9 w-20" />
              </div>
              <div className="space-y-1">
                <Label htmlFor="address">address</Label>
                <Input id="address" required value={address} onChange={(event) => setAddress(event.target.value)} className="h-9 w-72 font-mono" />
              </div>
            </>
          ) : (
            <div className="space-y-1">
              <Label htmlFor="base-url">baseUrl</Label>
              <Input id="base-url" required value={baseUrl} onChange={(event) => setBaseUrl(event.target.value)} className="h-9 w-72" />
            </div>
          )}
          <Button type="submit" size="sm" disabled={pending}>
            Add
          </Button>
        </form>
      ) : null}
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Name</TableHead>
            <TableHead>Type</TableHead>
            <TableHead>Identity</TableHead>
            <TableHead />
          </TableRow>
        </TableHeader>
        <TableBody>
          {assets.map((asset) => (
            <TableRow key={asset.id}>
              <TableCell>{asset.name}</TableCell>
              <TableCell>{asset.type}</TableCell>
              <TableCell className="font-mono text-xs">
                {asset.type === "contract"
                  ? `${asset.chainId ?? "—"} ${asset.address ?? ""}`
                  : asset.type === "web_app"
                    ? asset.config.baseUrl
                    : asset.type}
              </TableCell>
              <TableCell className="space-x-2">
                {canScan ? (
                  <Button size="sm" variant="outline" disabled={pending} onClick={() => void startScan(asset.id)}>
                    Scan
                  </Button>
                ) : null}
                {canScan && asset.type === "web_app" ? (
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={pending}
                    onClick={() => void scanDashboardSources(asset.id)}
                  >
                    Scan dashboard sources
                  </Button>
                ) : null}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}
