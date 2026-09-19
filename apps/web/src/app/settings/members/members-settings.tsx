"use client";

import { FormEvent, useEffect, useState } from "react";
import { OperatorNav } from "@/components/operator-nav";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ApiError, apiFetch } from "@/lib/api";
import { can, operatorError } from "@/lib/operator";
import { usePrincipal } from "@/lib/use-principal";
import type { AuthenticatedPrincipal } from "@omnivigil/core";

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

export function MembersSettingsView({
  me,
  members,
  email,
  role,
  banner,
  error,
  pending,
  showNav = true,
  onEmail,
  onRole,
  onInvite,
  onRemove,
  onDismissBanner,
}: {
  me: AuthenticatedPrincipal | null;
  members: MemberRow[];
  email: string;
  role: "admin" | "analyst" | "viewer";
  banner: string | null;
  error: string | null;
  pending: boolean;
  showNav?: boolean;
  onEmail: (value: string) => void;
  onRole: (value: "admin" | "analyst" | "viewer") => void;
  onInvite: (event: FormEvent) => void;
  onRemove: (userId: string) => void;
  onDismissBanner: () => void;
}) {
  const canInvite = can(me?.role, "tenant:update") && (me?.role === "owner" || me?.role === "admin");
  const canRemove = me?.role === "owner" || me?.role === "admin";
  const ownerCount = members.filter((row) => row.role === "owner").length;
  const nav = showNav ? <OperatorNav email={me?.email} role={me?.role} /> : null;

  if (me?.role === "viewer") {
    return (
      <div className="min-h-screen">
        {nav}
        <main className="mx-auto max-w-3xl px-4 py-6">
          <p className="text-sm text-destructive">403 — you do not have permission for this action.</p>
        </main>
      </div>
    );
  }

  return (
    <div className="min-h-screen">
      {nav}
      <main className="mx-auto flex max-w-3xl flex-col gap-5 px-4 py-6">
        <header>
          <h1 className="text-xl font-semibold tracking-tight">Members</h1>
          <p className="text-sm text-muted-foreground">
            Invite admins, analysts, or viewers. Tokens are shown once — no email is sent.
          </p>
        </header>
        {error ? <p className="text-sm text-destructive">{error}</p> : null}
        {banner ? (
          <div className="flex items-start justify-between gap-2 rounded-md border border-border bg-muted/40 p-3">
            <p className="text-xs break-all">
              Invite link (shown once): <code>{banner}</code>
            </p>
            <Button size="sm" variant="ghost" onClick={onDismissBanner}>
              Dismiss
            </Button>
          </div>
        ) : null}
        {canInvite ? (
          <form className="flex flex-wrap items-end gap-2" onSubmit={onInvite}>
            <div className="space-y-1">
              <Label htmlFor="invite-email">Email</Label>
              <Input
                id="invite-email"
                type="email"
                required
                value={email}
                onChange={(event) => onEmail(event.target.value)}
                className="h-9 w-64"
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="invite-role">Role</Label>
              <select
                id="invite-role"
                className="h-9 rounded-md border border-input bg-background px-2 text-sm"
                value={role}
                onChange={(event) => onRole(event.target.value as "admin" | "analyst" | "viewer")}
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
          {members.map((row) => {
            const isLastOwner = row.role === "owner" && ownerCount <= 1;
            const showRemove = canRemove && !isLastOwner;
            return (
              <li key={row.userId} className="flex items-center justify-between gap-3 px-3 py-2 text-sm">
                <div>
                  <div>{row.email}</div>
                  <div className="text-xs text-muted-foreground">
                    {row.role} · {row.status}
                  </div>
                </div>
                {showRemove ? (
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={pending}
                    onClick={() => onRemove(row.userId)}
                  >
                    Remove
                  </Button>
                ) : null}
              </li>
            );
          })}
          {members.length === 0 ? (
            <li className="px-3 py-4 text-sm text-muted-foreground">No members yet.</li>
          ) : null}
        </ul>
      </main>
    </div>
  );
}

export function MembersSettings() {
  const { me, error: sessionError } = usePrincipal();
  const [members, setMembers] = useState<MemberRow[]>([]);
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<"admin" | "analyst" | "viewer">("analyst");
  const [banner, setBanner] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function load() {
    try {
      const rows = await apiFetch<MemberRow[]>("/v1/members");
      setMembers(rows);
      setError(null);
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        setError("403 — you do not have permission for this action.");
        return;
      }
      setError(operatorError(err, "Unable to load members."));
    }
  }

  useEffect(() => {
    if (me && me.role !== "viewer") void load();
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
    <MembersSettingsView
      me={me}
      members={members}
      email={email}
      role={role}
      banner={banner}
      error={sessionError ?? error}
      pending={pending}
      onEmail={setEmail}
      onRole={setRole}
      onInvite={(event) => void onInvite(event)}
      onRemove={(userId) => void onRemove(userId)}
      onDismissBanner={() => setBanner(null)}
    />
  );
}
