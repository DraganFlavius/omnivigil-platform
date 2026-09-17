"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { buttonVariants } from "@/components/ui/button";
import {
  projectPath,
  scanPath,
  tenantCompliancePath,
  tenantFindingsPath,
  tenantHome,
  tenantReportsPath,
} from "@/lib/paths";
import { endSession } from "@/lib/session";
import { cn } from "@/lib/utils";

function parseTenantPath(pathname: string) {
  const parts = pathname.split("/").filter(Boolean);
  const tenantId = parts[0] === "t" ? parts[1] : undefined;
  const projectId = parts[2] === "p" ? parts[3] : undefined;
  const scanIndex = parts.indexOf("scans");
  const scanId = scanIndex >= 0 ? parts[scanIndex + 1] : undefined;
  return { tenantId, projectId, scanId };
}

export function AppNav() {
  const pathname = usePathname();
  const router = useRouter();
  const parsed = parseTenantPath(pathname);
  const tenantId = parsed.tenantId;

  const dashboardHref = parsed.tenantId && parsed.projectId && parsed.scanId
    ? scanPath(parsed.tenantId, parsed.projectId, parsed.scanId)
    : parsed.tenantId && parsed.projectId
      ? projectPath(parsed.tenantId, parsed.projectId)
      : tenantId
        ? tenantHome(tenantId)
        : "/dashboard";

  const links = tenantId
    ? [
        { href: dashboardHref, label: "Overview", match: dashboardHref },
        { href: tenantFindingsPath(tenantId), label: "Findings", match: "/findings" },
        { href: tenantReportsPath(tenantId), label: "Reports", match: "/reports" },
        { href: tenantCompliancePath(tenantId), label: "Compliance", match: "/compliance" },
        { href: tenantHome(tenantId), label: "Projects", match: `/t/${tenantId}` },
      ]
    : [
        { href: "/dashboard", label: "Dashboard", match: "/dashboard" },
        { href: "/findings", label: "Findings", match: "/findings" },
        { href: "/reports", label: "Reports", match: "/reports" },
        { href: "/compliance", label: "Compliance", match: "/compliance" },
        { href: "/projects", label: "Projects", match: "/projects" },
      ];

  async function signOut() {
    await endSession();
    router.push("/login");
  }

  return (
    <header className="border-b border-border bg-card/40">
      <div className="mx-auto flex max-w-6xl items-center justify-between gap-4 px-6 py-4">
        <Link href={tenantId ? tenantHome(tenantId) : "/"} className="text-sm font-medium uppercase tracking-[0.2em] text-primary">
          OmniVigil
        </Link>
        <nav className="flex flex-wrap items-center gap-1">
          {links.map((link) => (
            <Link
              key={link.label}
              href={link.href}
              className={cn(
                buttonVariants({
                  variant: pathname === link.href || (link.match !== `/t/${tenantId}` && pathname.includes(link.match))
                    ? "default"
                    : "ghost",
                  size: "sm",
                }),
              )}
            >
              {link.label}
            </Link>
          ))}
          {tenantId ? (
            <button type="button" className={cn(buttonVariants({ variant: "outline", size: "sm" }))} onClick={() => void signOut()}>
              Sign out
            </button>
          ) : (
            <Link href="/login" className={cn(buttonVariants({ variant: "outline", size: "sm" }))}>
              Sign in
            </Link>
          )}
        </nav>
      </div>
    </header>
  );
}
