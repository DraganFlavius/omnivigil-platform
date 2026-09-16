"use client";

import { useMemo } from "react";
import {
  Background,
  Controls,
  MiniMap,
  ReactFlow,
  type Edge,
  type Node,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";

export interface GraphNode {
  id: string;
  label: string;
  assetId?: string;
}

export interface GraphEdge {
  from: string;
  to: string;
  label?: string;
}

export function AttackGraph({
  title,
  nodes,
  edges,
}: {
  title: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
}) {
  const flowNodes: Node[] = useMemo(
    () =>
      nodes.map((node, index) => ({
        id: node.id,
        position: { x: 40 + (index % 4) * 220, y: 24 + Math.floor(index / 4) * 110 },
        data: { label: node.label },
        style: {
          border: "1px solid hsl(172 40% 30%)",
          background: "hsl(222 30% 12%)",
          color: "hsl(180 20% 92%)",
          borderRadius: 8,
          padding: 8,
          fontSize: 12,
          width: 180,
        },
      })),
    [nodes],
  );
  const flowEdges: Edge[] = useMemo(
    () =>
      edges.map((edge, index) => ({
        id: `${edge.from}-${edge.to}-${index}`,
        source: edge.from,
        target: edge.to,
        label: edge.label,
        animated: true,
      })),
    [edges],
  );

  if (nodes.length === 0) {
    return (
      <p className="text-sm text-muted-foreground">No attack-path nodes for {title}.</p>
    );
  }

  return (
    <div className="h-[360px] w-full overflow-hidden rounded-md border border-border">
      <ReactFlow nodes={flowNodes} edges={flowEdges} fitView proOptions={{ hideAttribution: true }}>
        <Background />
        <MiniMap pannable zoomable />
        <Controls />
      </ReactFlow>
    </div>
  );
}
