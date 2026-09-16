"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { buttonVariants } from "@/components/ui/button";
import { cn } from "@/lib/utils";

const LINKS = [
  { href: "/dashboard", label: "Dashboard" },
  { href: "/findings", label: "Findings" },
  { href: "/reports", label: "Reports" },
  { href: "/compliance", label: "Compliance" },
  { href: "/projects", label: "Projects" },
];

export function AppNav() {
  const pathname = usePathname();
  return (
    <header className="border-b border-border bg-card/40">
      <div className="mx-auto flex max-w-6xl items-center justify-between gap-4 px-6 py-4">
        <Link href="/" className="text-sm font-medium uppercase tracking-[0.2em] text-primary">
          OmniVigil
        </Link>
        <nav className="flex flex-wrap items-center gap-1">
          {LINKS.map((link) => (
            <Link
              key={link.href}
              href={link.href}
              className={cn(
                buttonVariants({ variant: pathname.startsWith(link.href) ? "default" : "ghost", size: "sm" }),
              )}
            >
              {link.label}
            </Link>
          ))}
          <Link href="/login" className={cn(buttonVariants({ variant: "outline", size: "sm" }))}>
            Sign in
          </Link>
        </nav>
      </div>
    </header>
  );
}
