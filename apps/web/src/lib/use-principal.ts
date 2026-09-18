"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import type { AuthenticatedPrincipal } from "@omnivigil/core";

export function usePrincipal() {
  const router = useRouter();
  const [me, setMe] = useState<AuthenticatedPrincipal | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void fetch("/api/session", { credentials: "same-origin" })
      .then(async (response) => {
        if (response.status === 401) {
          router.replace("/login?next=/projects");
          return;
        }
        if (!response.ok) {
          setError(response.status >= 500 ? "server error" : "Unable to load session.");
          return;
        }
        setMe((await response.json()) as AuthenticatedPrincipal);
      })
      .catch(() => {
        setError("network");
      });
  }, [router]);

  return { me, error };
}
