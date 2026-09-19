"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { buttonVariants } from "@/components/ui/button";
import { endSession } from "@/lib/session";
import { cn } from "@/lib/utils";

export function OperatorNav({ email, role }: { email?: string; role?: string }) {
  const router = useRouter();

  async function signOut() {
    await endSession();
    router.push("/login");
  }

  return (
    <header className="border-b border-border bg-card/60">
      <div className="mx-auto flex max-w-6xl items-center justify-between gap-3 px-4 py-2">
        <Link href="/projects" className="text-xs font-medium uppercase tracking-[0.18em] text-primary">
          OmniVigil
        </Link>
        <nav className="flex items-center gap-2 text-xs text-muted-foreground">
          <Link href="/projects" className={cn(buttonVariants({ variant: "ghost", size: "sm" }))}>
            Projects
          </Link>
          {role === "owner" || role === "admin" || role === "analyst" ? (
            <Link href="/settings/members" className={cn(buttonVariants({ variant: "ghost", size: "sm" }))}>
              Members
            </Link>
          ) : null}
          {email ? (
            <span className="hidden sm:inline">
              {email}
              {role ? ` · ${role}` : ""}
            </span>
          ) : null}
          <button
            type="button"
            className={cn(buttonVariants({ variant: "outline", size: "sm" }))}
            onClick={() => void signOut()}
          >
            Sign out
          </button>
        </nav>
      </div>
    </header>
  );
}
