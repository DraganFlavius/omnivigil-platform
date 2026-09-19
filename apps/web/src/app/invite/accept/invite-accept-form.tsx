"use client";

import { FormEvent, useMemo, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { setSignedInFlag } from "@/lib/session";

export function InviteAcceptForm() {
  const router = useRouter();
  const params = useSearchParams();
  const initialToken = useMemo(() => params.get("token") ?? "", [params]);
  const [token, setToken] = useState(initialToken);
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function onSubmit(event: FormEvent) {
    event.preventDefault();
    setPending(true);
    setError(null);
    try {
      const response = await fetch("/api/invite/accept", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token, name, password }),
      });
      const payload = (await response.json().catch(() => null)) as
        | { ok?: boolean; csrfToken?: string; error?: { message?: string; code?: string } }
        | null;
      if (!response.ok) {
        setError(payload?.error?.message ?? payload?.error?.code ?? "Unable to accept invite.");
        return;
      }
      setSignedInFlag(payload?.csrfToken);
      router.push("/projects");
    } catch {
      setError("network");
    } finally {
      setPending(false);
    }
  }

  return (
    <form className="mx-auto mt-16 w-full max-w-sm space-y-3 px-4" onSubmit={(event) => void onSubmit(event)}>
      <h1 className="text-xl font-semibold tracking-tight">Accept invite</h1>
      <p className="text-sm text-muted-foreground">Set your name and password to join the tenant.</p>
      <div className="space-y-1">
        <Label htmlFor="invite-token">Token</Label>
        <Input
          id="invite-token"
          required
          value={token}
          onChange={(event) => setToken(event.target.value)}
          autoComplete="off"
        />
      </div>
      <div className="space-y-1">
        <Label htmlFor="invite-name">Name</Label>
        <Input id="invite-name" required value={name} onChange={(event) => setName(event.target.value)} />
      </div>
      <div className="space-y-1">
        <Label htmlFor="invite-password">Password</Label>
        <Input
          id="invite-password"
          type="password"
          required
          minLength={12}
          value={password}
          onChange={(event) => setPassword(event.target.value)}
        />
      </div>
      {error ? <p className="text-sm text-destructive">{error}</p> : null}
      <Button className="w-full" type="submit" disabled={pending}>
        {pending ? "Accepting…" : "Accept invite"}
      </Button>
    </form>
  );
}
