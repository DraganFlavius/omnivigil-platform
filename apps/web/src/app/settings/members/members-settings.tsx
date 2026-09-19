"use client";

import { FormEvent, useEffect, useState } from "react";
import { OperatorNav } from "@/components/operator-nav";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { apiFetch } from "@/lib/api";
import { can, operatorError } from "@/lib/operator";
import { usePrincipal } from "@/lib/use-principal";

type MemberRow = {
  userId: string;
  email: string;
  role: string;
  status: "active" | "invited";
};

type InviteResponse = MemberRow & {
  inviteUrl?: string;
  inviteToken?: string;
  invited?: boolean;
  existingUser?: boolean;
};

export function MembersSettings() {
  const { me, error: sessionError } = usePrincipal();
  const [members, setMembers] = useState<MemberRow[]>([]);
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<"admin" | "analyst" | "viewer">("analyst");
  const [banner, setBanner] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  const canInvite = can(me?.role, "tenant:update") && (me?.role === "owner" || me?.role === "admin");
  const canRemove = me?.role === "owner" || me?.role === "admin";

  async function load() {
    try {
      const rows = await apiFetch<MemberRow[]>("/v1/members");
      setMembers(rows);
      setError(null);
    } catch (err) {
      setError(operatorError(err, "Unable to load members."));
    }
  }

  useEffect(() => {
    if (me) void load();
  }, [me]);

  async function onInvite(event: FormEvent) {
    event.preventDefault();
    setPending(true);
    setBanner(null);
    try {
      const created = await apiFetch<InviteResponse>("/v1/members/invite", {
        method: "POST",
        body: JSON.stringify({ email, role }),
      });
      if (created.inviteToken) {
        const path = created.inviteUrl ?? "/invite/accept";
        setBanner(`${path}?token=${created.inviteToken}`);
      }
      setEmail("");
      await load();
    } catch (err) {
      setError(operatorError(err, "Unable to invite."));
    } finally {
      setPending(false);
    }
  }

  async function onRemove(userId: string) {
    setPending(true);
    try {
      await apiFetch(`/v1/members/${userId}`, { method: "DELETE" });
      await load();
    } catch (err) {
      setError(operatorError(err, "Unable to remove member."));
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="min-h-screen">
      <OperatorNav email={me?.email} role={me?.role} />
      <main className="mx-auto flex max-w-3xl flex-col gap-5 px-4 py-6">
        <header>
          <h1 className="text-xl font-semibold tracking-tight">Members</h1>
          <p className="text-sm text-muted-foreground">
            Invite analysts or viewers. Tokens are shown once — no email is sent.
          </p>
        </header>
        {sessionError || error ? <p className="text-sm text-destructive">{sessionError ?? error}</p> : null}
        {banner ? (
          <div className="flex items-start justify-between gap-2 rounded-md border border-border bg-muted/40 p-3">
            <p className="text-xs break-all">
              Invite link (shown once): <code>{banner}</code>
            </p>
            <Button size="sm" variant="ghost" onClick={() => setBanner(null)}>
              Dismiss
            </Button>
          </div>
        ) : null}
        {canInvite ? (
          <form className="flex flex-wrap items-end gap-2" onSubmit={(event) => void onInvite(event)}>
            <div className="space-y-1">
              <Label htmlFor="invite-email">Email</Label>
              <Input
                id="invite-email"
                type="email"
                required
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                className="h-9 w-64"
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="invite-role">Role</Label>
              <select
                id="invite-role"
                className="h-9 rounded-md border border-input bg-background px-2 text-sm"
                value={role}
                onChange={(event) => setRole(event.target.value as "admin" | "analyst" | "viewer")}
              >
                <option value="admin">admin</option>
                <option value="analyst">analyst</option>
                <option value="viewer">viewer</option>
              </select>
            </div>
            <Button type="submit" disabled={pending}>
              Invite
            </Button>
          </form>
        ) : null}
        <ul className="divide-y divide-border rounded-md border border-border">
          {members.map((row) => (
            <li key={row.userId} className="flex items-center justify-between gap-3 px-3 py-2 text-sm">
              <div>
                <div>{row.email}</div>
                <div className="text-xs text-muted-foreground">
                  {row.role} · {row.status}
                </div>
              </div>
              {canRemove && row.userId !== me?.userId ? (
                <Button
                  size="sm"
                  variant="outline"
                  disabled={pending}
                  onClick={() => void onRemove(row.userId)}
                >
                  Remove
                </Button>
              ) : null}
            </li>
          ))}
          {members.length === 0 ? (
            <li className="px-3 py-4 text-sm text-muted-foreground">No members yet.</li>
          ) : null}
        </ul>
      </main>
    </div>
  );
}
