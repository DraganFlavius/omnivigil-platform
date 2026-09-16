import Link from "next/link";
import { buttonVariants } from "@/components/ui/button";
import { cn } from "@/lib/utils";

export default function HomePage() {
  return (
    <main className="mx-auto flex min-h-screen max-w-5xl flex-col justify-center gap-10 px-6 py-16">
      <div className="space-y-4">
        <p className="text-sm font-medium uppercase tracking-[0.2em] text-primary">OmniVigil</p>
        <h1 className="text-4xl font-semibold tracking-tight md:text-5xl">
          Vulnerability intelligence for the asset owner — and no one else.
        </h1>
        <p className="max-w-2xl text-lg text-muted-foreground">
          Dual coverage for smart contracts and traditional applications. Findings stay inside the
          tenant. OmniVigil does not generate or execute exploits.
        </p>
      </div>
      <div className="flex gap-3">
        <Link href="/login" className={cn(buttonVariants())}>
          Sign in
        </Link>
        <Link href="/dashboard" className={cn(buttonVariants({ variant: "outline" }))}>
          Dashboard
        </Link>
      </div>
    </main>
  );
}
