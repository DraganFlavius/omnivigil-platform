"use client";

import { parseUnifiedDiff } from "@/lib/unified-diff";
import { cn } from "@/lib/utils";

export function UnifiedDiffViewer({
  patch,
  className,
}: {
  patch: string;
  className?: string;
}) {
  const lines = parseUnifiedDiff(patch);
  return (
    <div className={cn("overflow-x-auto rounded-md border border-border bg-background font-mono text-xs", className)}>
      <table className="w-full border-collapse">
        <tbody>
          {lines.map((line, index) => (
            <tr
              key={`${line.kind}-${index}`}
              className={cn(
                line.kind === "add" && "bg-emerald-500/10 text-emerald-100",
                line.kind === "del" && "bg-red-500/10 text-red-200",
                line.kind === "hunk" && "bg-sky-500/10 text-sky-200",
                line.kind === "header" && "bg-muted/60 text-muted-foreground",
              )}
            >
              <td className="w-10 select-none border-r border-border/60 px-2 py-0.5 text-right text-[10px] text-muted-foreground">
                {line.oldLine ?? ""}
              </td>
              <td className="w-10 select-none border-r border-border/60 px-2 py-0.5 text-right text-[10px] text-muted-foreground">
                {line.newLine ?? ""}
              </td>
              <td className="whitespace-pre px-3 py-0.5">
                <span className="mr-2 text-muted-foreground">
                  {line.kind === "add" ? "+" : line.kind === "del" ? "-" : line.kind === "hunk" ? "@" : " "}
                </span>
                {line.text}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
