"use client";

import { useMemo } from "react";
import type { ScanOverviewMetrics } from "@/lib/scan-metrics";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

export function ScanOverview({
  title,
  subtitle,
  metrics,
}: {
  title: string;
  subtitle: string;
  metrics: ScanOverviewMetrics;
}) {
  const cards = useMemo(
    () => [
      { label: "Critical", value: metrics.critical, hint: "Owner-blocking" },
      { label: "High", value: metrics.high, hint: "Schedule this sprint" },
      { label: "Medium", value: metrics.medium, hint: "Backlog with SLA" },
      {
        label: "Avg AI confidence",
        value: `${metrics.averageConfidencePercent.toFixed(1)}%`,
        hint: `Score ${metrics.averageConfidenceScore.toFixed(2)} · ${metrics.inScope} in-scope`,
      },
    ],
    [metrics],
  );

  return (
    <section className="space-y-4">
      <header>
        <h1 className="text-3xl font-semibold tracking-tight">{title}</h1>
        <p className="text-sm text-muted-foreground">{subtitle}</p>
      </header>
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {cards.map((card) => (
          <Card key={card.label}>
            <CardHeader>
              <CardDescription>{card.label}</CardDescription>
              <CardTitle className="text-3xl">{card.value}</CardTitle>
            </CardHeader>
            <CardContent>
              <p className="text-xs text-muted-foreground">{card.hint}</p>
            </CardContent>
          </Card>
        ))}
      </div>
      <p className="text-xs text-muted-foreground">
        {metrics.total} findings · {metrics.open} open · {metrics.low} low · {metrics.info} info. Likely false
        positives (FP &gt; 80) are excluded from in-scope counts.
      </p>
    </section>
  );
}
