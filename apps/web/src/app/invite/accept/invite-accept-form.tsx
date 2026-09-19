"use client";

import { FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

/** Presentational form used by the page and by render tests. */
export function InviteAcceptForm({
  token,
  name,
  password,
  error,
  pending,
  onToken,
  onName,
  onPassword,
  onSubmit,
}: {
  initialToken?: string;
  token: string;
  name: string;
  password: string;
  error: string | null;
  pending: boolean;
  onToken: (value: string) => void;
  onName: (value: string) => void;
  onPassword: (value: string) => void;
  onSubmit: (event: FormEvent) => void;
}) {
  return (
    <form className="mx-auto mt-16 w-full max-w-sm space-y-3 px-4" onSubmit={onSubmit}>
      <h1 className="text-xl font-semibold tracking-tight">Accept invite</h1>
      <p className="text-sm text-muted-foreground">Set your name and password to join the tenant.</p>
      <div className="space-y-1">
        <Label htmlFor="invite-token">Token</Label>
        <Input
          id="invite-token"
          required
          value={token}
          onChange={(event) => onToken(event.target.value)}
          autoComplete="off"
        />
      </div>
      <div className="space-y-1">
        <Label htmlFor="invite-name">Name</Label>
        <Input id="invite-name" required value={name} onChange={(event) => onName(event.target.value)} />
      </div>
      <div className="space-y-1">
        <Label htmlFor="invite-password">Password</Label>
        <Input
          id="invite-password"
          type="password"
          required
          minLength={12}
          value={password}
          onChange={(event) => onPassword(event.target.value)}
        />
      </div>
      {error ? <p className="text-sm text-destructive">{error}</p> : null}
      <Button className="w-full" type="submit" disabled={pending}>
        {pending ? "Accepting…" : "Accept invite"}
      </Button>
    </form>
  );
}
