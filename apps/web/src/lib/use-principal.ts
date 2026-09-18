"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { apiFetch } from "@/lib/api";
import type { AuthenticatedPrincipal } from "@omnivigil/core";

export function usePrincipal() {
  const router = useRouter();
  const [me, setMe] = useState<AuthenticatedPrincipal | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void apiFetch<AuthenticatedPrincipal>("/v1/auth/me")
      .then(setMe)
      .catch((err: unknown) => {
        const status = typeof err === "object" && err && "status" in err ? Number(err.status) : 0;
        if (status === 401) {
          router.replace("/login?next=/projects");
          return;
        }
        setError(err instanceof Error ? err.message : "Unable to load session.");
      });
  }, [router]);

  return { me, error };
}
