import Link from "next/link";
import { buttonVariants } from "@/components/ui/button";
import { OPERATOR_TAGLINE } from "@/lib/operator";
import { cn } from "@/lib/utils";

export default function HomePage() {
  return (
    <main className="mx-auto flex min-h-screen max-w-5xl flex-col justify-center gap-8 px-6 py-16">
      <div className="space-y-3">
        <p className="text-xs font-medium uppercase tracking-[0.18em] text-primary">OmniVigil</p>
        <h1 className="text-3xl font-semibold tracking-tight md:text-4xl">{OPERATOR_TAGLINE}</h1>
        <p className="max-w-2xl text-muted-foreground">
          Operator console for tenant findings, watches, destinations, and audit export. OmniVigil does
          not generate or execute exploits.
        </p>
      </div>
      <div className="flex gap-3">
        <Link href="/login" className={cn(buttonVariants())}>
          Sign in
        </Link>
        <Link href="/projects" className={cn(buttonVariants({ variant: "outline" }))}>
          Projects
        </Link>
      </div>
    </main>
  );
}
