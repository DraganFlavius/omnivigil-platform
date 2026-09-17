"use client";

import { useMemo } from "react";
import {
  Background,
  Controls,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
  ReactFlowProvider,
  type Edge,
  type Node,
  type NodeTypes,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import type { AssetType, AttackPathEdge, AttackPathNode } from "@omnivigil/core";
import { layoutGraph, nodesFromEdges } from "@/lib/attack-graph";
import type { ApiAsset } from "@/lib/types";
import { cn } from "@/lib/utils";

type AssetNodeData = {
  label: string;
  assetType: AssetType | "unknown";
};

const TYPE_STYLES: Record<AssetType | "unknown", string> = {
  contract: "border-amber-400/70 bg-amber-950/50 text-amber-50",
  web_app: "border-cyan-400/70 bg-cyan-950/50 text-cyan-50",
  api: "border-violet-400/70 bg-violet-950/50 text-violet-50",
  repository: "border-slate-400/70 bg-slate-900 text-slate-50",
  infrastructure: "border-emerald-400/70 bg-emerald-950/50 text-emerald-50",
  unknown: "border-border bg-card text-foreground",
};

const TYPE_LABEL: Record<AssetType | "unknown", string> = {
  contract: "Smart contract",
  web_app: "Web application",
  api: "Internal API",
  repository: "Repository",
  infrastructure: "Infrastructure",
  unknown: "Asset",
};

function AssetGraphNode({ data }: { data: AssetNodeData }) {
  return (
    <div className={cn("min-w-[180px] rounded-md border px-3 py-2 shadow-sm", TYPE_STYLES[data.assetType])}>
      <Handle type="target" position={Position.Left} className="!bg-primary" />
      <p className="text-[10px] uppercase tracking-[0.16em] opacity-70">{TYPE_LABEL[data.assetType]}</p>
      <p className="mt-1 text-sm font-medium leading-tight">{data.label}</p>
      <Handle type="source" position={Position.Right} className="!bg-primary" />
    </div>
  );
}

const nodeTypes: NodeTypes = { asset: AssetGraphNode };

export function AttackGraphViewer({
  title,
  edges,
  nodes = [],
  assets = [],
  className,
}: {
  title: string;
  edges: AttackPathEdge[];
  nodes?: AttackPathNode[];
  assets?: Array<Pick<ApiAsset, "id" | "name" | "type">>;
  className?: string;
}) {
  const graphNodes = useMemo(() => nodesFromEdges(edges, nodes, assets), [edges, nodes, assets]);
  const positions = useMemo(() => layoutGraph(graphNodes, edges), [graphNodes, edges]);
  const positionById = useMemo(() => new Map(positions.map((item) => [item.id, item])), [positions]);

  const flowNodes: Node<AssetNodeData>[] = useMemo(
    () =>
      graphNodes.map((node) => {
        const position = positionById.get(node.id) ?? { x: 0, y: 0 };
        return {
          id: node.id,
          type: "asset",
          position: { x: position.x, y: position.y },
          data: { label: node.label, assetType: node.assetType },
        };
      }),
    [graphNodes, positionById],
  );

  const flowEdges: Edge[] = useMemo(
    () =>
      edges.map((edge, index) => ({
        id: `${edge.from}-${edge.to}-${index}`,
        source: edge.from,
        target: edge.to,
        label: edge.label,
        animated: true,
        style: { stroke: "hsl(172 66% 40%)" },
        labelStyle: { fill: "hsl(210 40% 96%)", fontSize: 10 },
      })),
    [edges],
  );

  if (graphNodes.length === 0) {
    return <p className="text-sm text-muted-foreground">No attack-path nodes for {title}.</p>;
  }

  return (
    <div className={cn("h-[420px] w-full overflow-hidden rounded-md border border-border", className)}>
      <ReactFlowProvider>
        <ReactFlow
          nodes={flowNodes}
          edges={flowEdges}
          nodeTypes={nodeTypes}
          fitView
          proOptions={{ hideAttribution: true }}
        >
          <Background />
          <MiniMap pannable zoomable />
          <Controls />
        </ReactFlow>
      </ReactFlowProvider>
    </div>
  );
}
