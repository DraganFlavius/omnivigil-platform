import { cva, type VariantProps } from "class-variance-authority";
import * as React from "react";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium uppercase tracking-wide",
  {
    variants: {
      variant: {
        default: "border-transparent bg-primary/15 text-primary",
        outline: "border-border text-muted-foreground",
        critical: "border-transparent bg-red-500/20 text-red-300",
        high: "border-transparent bg-orange-500/20 text-orange-300",
        medium: "border-transparent bg-amber-500/20 text-amber-200",
        low: "border-transparent bg-sky-500/20 text-sky-200",
        info: "border-transparent bg-slate-500/20 text-slate-200",
        success: "border-transparent bg-emerald-500/20 text-emerald-200",
      },
    },
    defaultVariants: { variant: "default" },
  },
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLDivElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <div className={cn(badgeVariants({ variant }), className)} {...props} />;
}
