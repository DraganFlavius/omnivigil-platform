"use client";

import { FormEvent, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { ownershipBindingMessage, type UserRole } from "@omnivigil/core";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { apiFetch } from "@/lib/api";
import { can, operatorError } from "@/lib/operator";
import type { ApiAsset, MetaFlags } from "@/lib/types";

export function OwnershipBadge({
  status,
  method,
}: {
  status?: ApiAsset["ownershipStatus"];
  method?: ApiAsset["ownershipMethod"];
}) {
  if (status === "verified" && method === "demo_flag") {
    return <Badge variant="medium">demo — not for production</Badge>;
  }
  if (status === "verified") {
    return <Badge variant="success">verified</Badge>;
  }
  if (status === "failed") {
    return <Badge variant="critical">failed</Badge>;
  }
  return <Badge variant="outline">unverified</Badge>;
}

export function canStartScan(asset: Pick<ApiAsset, "ownershipStatus">, allowUnverified: boolean): boolean {
  return asset.ownershipStatus === "verified" || allowUnverified;
}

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
  const [allowUnverified, setAllowUnverified] = useState(false);
  const [sigByAsset, setSigByAsset] = useState<Record<string, string>>({});
  const [dnsHint, setDnsHint] = useState<string | null>(null);
  const canCreate = can(role, "asset:create");
  const canScan = can(role, "scan:create");
  const canProve = can(role, "asset:update");

  async function load() {
    try {
      const [rows, flags] = await Promise.all([
        apiFetch<ApiAsset[]>(`/v1/projects/${projectId}/assets`),
        apiFetch<MetaFlags>("/v1/meta/flags"),
      ]);
      setAssets(rows);
      setAllowUnverified(flags.allowUnverifiedAssets === true);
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

  async function proveDns(assetId: string) {
    setPending(true);
    try {
      const result = await apiFetch<{ status: string; token?: string; txtName?: string }>(
        `/v1/assets/${assetId}/ownership/dns`,
        { method: "POST", body: JSON.stringify({}) },
      );
      if (result.token && result.txtName) {
        setDnsHint(`Publish TXT ${result.txtName} = ${result.token}, then verify again.`);
      } else {
        setDnsHint(null);
      }
      await load();
    } catch (err) {
      setError(operatorError(err, "Unable to verify DNS ownership."));
    } finally {
      setPending(false);
    }
  }

  async function proveSig(asset: ApiAsset) {
    if (asset.type !== "contract" || asset.chainId == null || !asset.address) return;
    const message = ownershipBindingMessage(asset.tenantId, asset.chainId, asset.address);
    const signature = (sigByAsset[asset.id] ?? "").trim();
    setPending(true);
    try {
      await apiFetch(`/v1/assets/${asset.id}/ownership/sig`, {
        method: "POST",
        body: JSON.stringify({ message, signature }),
      });
      await load();
    } catch (err) {
      setError(operatorError(err, "Unable to verify signed ownership."));
    } finally {
      setPending(false);
    }
  }

  async function proveDemo(assetId: string) {
    setPending(true);
    try {
      await apiFetch(`/v1/assets/${assetId}/ownership/demo`, { method: "POST" });
      await load();
    } catch (err) {
      setError(operatorError(err, "Unable to apply demo ownership."));
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="space-y-4">
      {error ? <p className="text-sm text-destructive">{error}</p> : null}
      {dnsHint ? <p className="text-sm text-muted-foreground">{dnsHint}</p> : null}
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
            <TableHead>Ownership</TableHead>
            <TableHead>Identity</TableHead>
            <TableHead />
          </TableRow>
        </TableHeader>
        <TableBody>
          {assets.map((asset) => {
            const scanEnabled = canScan && canStartScan(asset, allowUnverified);
            const binding =
              asset.type === "contract" && asset.chainId != null && asset.address
                ? ownershipBindingMessage(asset.tenantId, asset.chainId, asset.address)
                : null;
            return (
              <TableRow key={asset.id}>
                <TableCell>{asset.name}</TableCell>
                <TableCell>{asset.type}</TableCell>
                <TableCell>
                  <OwnershipBadge status={asset.ownershipStatus} method={asset.ownershipMethod} />
                </TableCell>
                <TableCell className="font-mono text-xs">
                  {asset.type === "contract"
                    ? `${asset.chainId ?? "—"} ${asset.address ?? ""}`
                    : asset.type === "web_app"
                      ? asset.config.baseUrl
                      : asset.type}
                </TableCell>
                <TableCell className="space-y-2">
                  <div className="space-x-2">
                    {canScan ? (
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={pending || !scanEnabled}
                        onClick={() => void startScan(asset.id)}
                      >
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
                    {canProve && (asset.type === "web_app" || asset.type === "api") ? (
                      <Button size="sm" variant="outline" disabled={pending} onClick={() => void proveDns(asset.id)}>
                        DNS TXT
                      </Button>
                    ) : null}
                    {canProve && allowUnverified ? (
                      <Button size="sm" variant="outline" disabled={pending} onClick={() => void proveDemo(asset.id)}>
                        Demo verify
                      </Button>
                    ) : null}
                  </div>
                  {canProve && binding ? (
                    <div className="flex flex-wrap items-end gap-2">
                      <div className="space-y-1">
                        <Label className="text-xs">Sign {binding}</Label>
                        <Input
                          className="h-8 w-72 font-mono text-xs"
                          placeholder="0x signature"
                          value={sigByAsset[asset.id] ?? ""}
                          onChange={(event) =>
                            setSigByAsset((current) => ({ ...current, [asset.id]: event.target.value }))
                          }
                        />
                      </div>
                      <Button size="sm" variant="outline" disabled={pending} onClick={() => void proveSig(asset)}>
                        Verify signature
                      </Button>
                    </div>
                  ) : null}
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </div>
  );
}
