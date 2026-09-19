"use client";

import { FormEvent, useEffect, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { setSignedInFlag } from "@/lib/session";
import { InviteAcceptForm } from "./invite-accept-form";

export function InviteAcceptPageClient() {
  const router = useRouter();
  const params = useSearchParams();
  const [token, setToken] = useState(() => params.get("token") ?? "");
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  useEffect(() => {
    const fromQuery = params.get("token");
    if (fromQuery) setToken(fromQuery);
  }, [params]);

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
        if (response.status === 401) {
          setError("invite expired or invalid");
          return;
        }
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
    <InviteAcceptForm
      token={token}
      name={name}
      password={password}
      error={error}
      pending={pending}
      onToken={setToken}
      onName={setName}
      onPassword={setPassword}
      onSubmit={(event) => void onSubmit(event)}
    />
  );
}
