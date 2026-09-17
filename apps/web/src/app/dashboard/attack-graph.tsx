"use client";

import { AttackGraphViewer } from "@/components/attack-graph-viewer";
import type { AttackPathEdge, AttackPathNode } from "@omnivigil/core";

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
  return (
    <AttackGraphViewer
      title={title}
      nodes={nodes as AttackPathNode[]}
      edges={edges as AttackPathEdge[]}
    />
  );
}
