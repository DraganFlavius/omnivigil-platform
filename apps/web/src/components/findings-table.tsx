"use client";

import {
  flexRender,
  getCoreRowModel,
  getFilteredRowModel,
  getPaginationRowModel,
  getSortedRowModel,
  useReactTable,
  type ColumnDef,
  type ColumnFiltersState,
  type SortingState,
} from "@tanstack/react-table";
import Link from "next/link";
import { useMemo, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { findingConfidenceScore } from "@/lib/scan-metrics";
import type { ApiAsset, ApiFinding } from "@/lib/types";
import { cn } from "@/lib/utils";

const SEVERITY_VARIANT = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
  info: "info",
} as const;

function assetLabel(finding: ApiFinding, assets: ApiAsset[]): string {
  if (finding.asset?.name) return finding.asset.name;
  return assets.find((asset) => asset.id === finding.assetId)?.name ?? finding.assetId.slice(0, 8);
}

export function FindingsTable({
  findings,
  assets = [],
  hrefFor,
}: {
  findings: ApiFinding[];
  assets?: ApiAsset[];
  hrefFor: (finding: ApiFinding) => string;
}) {
  const [sorting, setSorting] = useState<SortingState>([{ id: "severity", desc: false }]);
  const [columnFilters, setColumnFilters] = useState<ColumnFiltersState>([]);
  const [globalFilter, setGlobalFilter] = useState("");
  const [hideLikelyFalsePositives, setHideLikelyFalsePositives] = useState(true);
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [statusFilter, setStatusFilter] = useState<string>("all");

  const data = useMemo(() => {
    return findings.filter((finding) => {
      if (hideLikelyFalsePositives && finding.falsePositiveProbability > 80) return false;
      if (severityFilter !== "all" && finding.severity !== severityFilter) return false;
      if (statusFilter !== "all" && finding.status !== statusFilter) return false;
      if (globalFilter) {
        const haystack = `${finding.title} ${assetLabel(finding, assets)}`.toLowerCase();
        if (!haystack.includes(globalFilter.toLowerCase())) return false;
      }
      return true;
    });
  }, [findings, hideLikelyFalsePositives, severityFilter, statusFilter, globalFilter, assets]);

  const columns = useMemo<ColumnDef<ApiFinding>[]>(
    () => [
      {
        accessorKey: "severity",
        header: "Severity",
        cell: ({ row }) => (
          <Badge variant={SEVERITY_VARIANT[row.original.severity]}>{row.original.severity}</Badge>
        ),
        sortingFn: (a, b) => {
          const order = ["critical", "high", "medium", "low", "info"];
          return order.indexOf(a.original.severity) - order.indexOf(b.original.severity);
        },
      },
      {
        accessorKey: "title",
        header: "Title",
        cell: ({ row }) => (
          <Link className="font-medium text-foreground hover:text-primary" href={hrefFor(row.original)}>
            {row.original.title}
          </Link>
        ),
      },
      {
        id: "asset",
        header: "Asset",
        accessorFn: (row) => assetLabel(row, assets),
        cell: ({ getValue }) => <span className="text-muted-foreground">{String(getValue())}</span>,
      },
      {
        id: "confidence",
        header: "AI confidence",
        accessorFn: (row) => findingConfidenceScore(row),
        cell: ({ row }) => {
          const score = findingConfidenceScore(row.original);
          return (
            <span className="tabular-nums">
              {(score * 100).toFixed(0)}%
              <span className="ml-1 text-[11px] text-muted-foreground">{score.toFixed(2)}</span>
            </span>
          );
        },
      },
      {
        accessorKey: "status",
        header: "Status",
        cell: ({ row }) => <Badge variant="outline">{row.original.status.replace("_", " ")}</Badge>,
      },
    ],
    [assets, hrefFor],
  );

  const table = useReactTable({
    data,
    columns,
    state: { sorting, columnFilters, globalFilter },
    onSortingChange: setSorting,
    onColumnFiltersChange: setColumnFilters,
    onGlobalFilterChange: setGlobalFilter,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getFilteredRowModel: getFilteredRowModel(),
    getPaginationRowModel: getPaginationRowModel(),
    initialState: { pagination: { pageSize: 10 } },
  });

  return (
    <div className="space-y-4">
      <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-1 flex-wrap items-center gap-2">
          <Input
            placeholder="Filter findings…"
            value={globalFilter}
            onChange={(event) => setGlobalFilter(event.target.value)}
            className="max-w-xs"
          />
          <select
            className="h-10 rounded-md border border-input bg-background px-3 text-sm"
            value={severityFilter}
            onChange={(event) => setSeverityFilter(event.target.value)}
          >
            <option value="all">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>
          <select
            className="h-10 rounded-md border border-input bg-background px-3 text-sm"
            value={statusFilter}
            onChange={(event) => setStatusFilter(event.target.value)}
          >
            <option value="all">All statuses</option>
            <option value="open">Open</option>
            <option value="confirmed">Confirmed</option>
            <option value="false_positive">False positive</option>
            <option value="remediated">Remediated</option>
            <option value="accepted_risk">Accepted risk</option>
          </select>
        </div>
        <label className="flex items-center gap-2 text-sm text-muted-foreground">
          <input
            type="checkbox"
            checked={hideLikelyFalsePositives}
            onChange={(event) => setHideLikelyFalsePositives(event.target.checked)}
          />
          Hide likely false positives (FP &gt; 80)
        </label>
      </div>
      <div className="rounded-md border border-border">
        <Table>
          <TableHeader>
            {table.getHeaderGroups().map((group) => (
              <TableRow key={group.id}>
                {group.headers.map((header) => (
                  <TableHead
                    key={header.id}
                    className={cn(header.column.getCanSort() && "cursor-pointer")}
                    onClick={header.column.getToggleSortingHandler()}
                  >
                    {flexRender(header.column.columnDef.header, header.getContext())}
                  </TableHead>
                ))}
              </TableRow>
            ))}
          </TableHeader>
          <TableBody>
            {table.getRowModel().rows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={columns.length} className="py-8 text-center text-muted-foreground">
                  No findings match the current facets.
                </TableCell>
              </TableRow>
            ) : (
              table.getRowModel().rows.map((row) => (
                <TableRow key={row.id}>
                  {row.getVisibleCells().map((cell) => (
                    <TableCell key={cell.id}>{flexRender(cell.column.columnDef.cell, cell.getContext())}</TableCell>
                  ))}
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </div>
      <div className="flex flex-wrap items-center justify-between gap-3 text-sm text-muted-foreground">
        <p>
          {data.length} rows · page {table.getState().pagination.pageIndex + 1} of {table.getPageCount() || 1}
        </p>
        <div className="flex gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={!table.getCanPreviousPage()}
            onClick={() => table.previousPage()}
          >
            Previous
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={!table.getCanNextPage()}
            onClick={() => table.nextPage()}
          >
            Next
          </Button>
        </div>
      </div>
    </div>
  );
}
