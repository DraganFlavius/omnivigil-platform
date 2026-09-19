"use client";

import { FormEvent, useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

export function LoginForm({
  email,
  password,
  error,
  sessionExpired = false,
  pending,
  ssoHref,
  onEmail,
  onPassword,
  onSubmit,
}: {
  email: string;
  password: string;
  error: string | null;
  sessionExpired?: boolean;
  pending: boolean;
  ssoHref: string | null;
  onEmail: (value: string) => void;
  onPassword: (value: string) => void;
  onSubmit: (event: FormEvent) => void;
}) {
  const [showPassword, setShowPassword] = useState(false);

  return (
    <form className="space-y-3" onSubmit={onSubmit}>
      {sessionExpired ? (
        <p className="text-sm text-muted-foreground">session expired</p>
      ) : null}
      <div className="space-y-1">
        <Label htmlFor="email">Email</Label>
        <Input
          id="email"
          type="email"
          autoComplete="username"
          required
          value={email}
          onChange={(event) => onEmail(event.target.value)}
        />
      </div>
      <div className="space-y-1">
        <Label htmlFor="password">Password</Label>
        <div className="relative">
          <Input
            id="password"
            type={showPassword ? "text" : "password"}
            autoComplete="current-password"
            required
            value={password}
            onChange={(event) => onPassword(event.target.value)}
            className="pr-16"
          />
          <button
            type="button"
            className="absolute inset-y-0 right-2 text-xs text-muted-foreground hover:text-foreground"
            onClick={() => setShowPassword((visible) => !visible)}
            aria-pressed={showPassword}
          >
            {showPassword ? "Hide" : "Show"}
          </button>
        </div>
      </div>
      {error ? <p className="text-sm text-destructive">{error}</p> : null}
      <Button className="w-full" type="submit" disabled={pending}>
        {pending ? "Signing in…" : "Sign in"}
      </Button>
      {ssoHref ? (
        <a
          className="flex h-10 w-full items-center justify-center rounded-md border border-border text-sm hover:bg-muted"
          href={ssoHref}
        >
          Sign in with SSO
        </a>
      ) : null}
    </form>
  );
}
