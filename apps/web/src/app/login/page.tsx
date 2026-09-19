"use client";

import { FormEvent, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { apiBaseUrl } from "@/lib/api-base";
import { setSignedInFlag } from "@/lib/session";
import { LoginForm } from "./login-form";

function loginErrorMessage(status: number, code: string | undefined): string {
  if (status === 401) return "invalid credentials";
  if (status >= 500) return "server error";
  return `${status} ${code ?? "error"}`;
}

function nextPath(): string {
  if (typeof window === "undefined") return "/projects";
  const next = new URLSearchParams(window.location.search).get("next");
  return next && next.startsWith("/") ? next : "/projects";
}

export default function LoginPage() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [sessionExpired, setSessionExpired] = useState(false);
  const [pending, setPending] = useState(false);
  const [ssoHref, setSsoHref] = useState<string | null>(null);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    if (params.has("next")) setSessionExpired(true);

    void fetch("/api/session", { credentials: "same-origin" })
      .then(async (response) => {
        if (response.ok) {
          router.replace(nextPath());
        }
      })
      .catch(() => {
        /* stay on login */
      });

    const start = `${apiBaseUrl()}/v1/auth/oidc/start`;
    void fetch(start, { method: "GET", redirect: "manual", credentials: "include" })
      .then((response) => {
        if (response.status !== 404) setSsoHref(start);
      })
      .catch(() => {
        /* SSO probe is best-effort; password login remains. */
      });
  }, [router]);

  async function onSubmit(event: FormEvent) {
    event.preventDefault();
    setPending(true);
    setError(null);
    try {
      const response = await fetch("/api/session", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });
      const body = (await response.json().catch(() => null)) as
        | { csrfToken?: unknown; error?: { code?: unknown } }
        | null;
      if (!response.ok) {
        const code = typeof body?.error?.code === "string" ? body.error.code : undefined;
        setError(loginErrorMessage(response.status, code));
        return;
      }
      const csrf = typeof body?.csrfToken === "string" ? body.csrfToken : undefined;
      setSignedInFlag(csrf);
      router.push(nextPath());
    } catch {
      setError("network");
    } finally {
      setPending(false);
    }
  }

  return (
    <main className="mx-auto flex min-h-screen max-w-md flex-col justify-center px-4">
      <Card>
        <CardHeader className="space-y-1 p-5">
          <p className="text-xs font-medium uppercase tracking-[0.18em] text-primary">OmniVigil</p>
          <CardTitle>Sign in</CardTitle>
          <CardDescription>
            Cookie session against the control-plane API. Findings stay with the asset owner.
          </CardDescription>
        </CardHeader>
        <CardContent className="p-5 pt-0">
          <LoginForm
            email={email}
            password={password}
            error={error}
            sessionExpired={sessionExpired}
            pending={pending}
            ssoHref={ssoHref}
            onEmail={setEmail}
            onPassword={setPassword}
            onSubmit={onSubmit}
          />
        </CardContent>
      </Card>
    </main>
  );
}
