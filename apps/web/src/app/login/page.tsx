"use client";

import { FormEvent, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { ApiError, apiFetch } from "@/lib/api";
import { apiBaseUrl } from "@/lib/api-base";
import { persistSession } from "@/lib/session";
import { LoginForm } from "./login-form";

interface LoginResponse {
  accessToken: string;
  csrfToken?: string;
}

export default function LoginPage() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const [ssoHref, setSsoHref] = useState<string | null>(null);

  useEffect(() => {
    const start = `${apiBaseUrl()}/v1/auth/oidc/start`;
    void fetch(start, { method: "GET", redirect: "manual", credentials: "include" })
      .then((response) => {
        if (response.status !== 404) setSsoHref(start);
      })
      .catch(() => {
        /* SSO probe is best-effort; password login remains. */
      });
  }, []);

  async function onSubmit(event: FormEvent) {
    event.preventDefault();
    setPending(true);
    setError(null);
    try {
      const result = await apiFetch<LoginResponse>("/v1/auth/login", {
        method: "POST",
        body: JSON.stringify({ email, password }),
      });
      await persistSession(result.accessToken, result.csrfToken);
      const next = new URLSearchParams(window.location.search).get("next");
      router.push(next && next.startsWith("/") ? next : "/projects");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Unable to sign in.");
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
