import type { AssetType, AttackPathEdge, AttackPathNode } from "@omnivigil/core";
import type { ApiAsset } from "./types";

export interface GraphNodeView {
  id: string;
  label: string;
  assetId?: string;
  findingId?: string;
  assetType: AssetType | "unknown";
}

export interface NodePosition {
  id: string;
  x: number;
  y: number;
}

export function inferAssetType(
  node: Pick<AttackPathNode, "id" | "label" | "assetId">,
  assets: Array<Pick<ApiAsset, "id" | "type" | "name">> = [],
): AssetType | "unknown" {
  const byId = node.assetId ? assets.find((asset) => asset.id === node.assetId) : undefined;
  if (byId) return byId.type;
  const byName = assets.find((asset) => node.label.toLowerCase().includes(asset.name.toLowerCase()));
  if (byName) return byName.type;
  const haystack = `${node.id} ${node.label}`.toLowerCase();
  if (/\b(contract|solidity|evm|vault|on-?chain)\b/.test(haystack)) return "contract";
  if (/\b(api|graphql|internal service)\b/.test(haystack)) return "api";
  if (/\b(web|frontend|ssrf|browser)\b/.test(haystack)) return "web_app";
  if (/\b(repo|repository|source)\b/.test(haystack)) return "repository";
  if (/\b(infra|k8s|cluster)\b/.test(haystack)) return "infrastructure";
  return "unknown";
}

export function nodesFromEdges(
  edges: AttackPathEdge[],
  nodes: AttackPathNode[] = [],
  assets: Array<Pick<ApiAsset, "id" | "type" | "name">> = [],
): GraphNodeView[] {
  const byId = new Map<string, GraphNodeView>();
  for (const node of nodes) {
    byId.set(node.id, {
      id: node.id,
      label: node.label,
      assetId: node.assetId,
      findingId: node.findingId,
      assetType: inferAssetType(node, assets),
    });
  }
  for (const edge of edges) {
    for (const id of [edge.from, edge.to]) {
      if (byId.has(id)) continue;
      byId.set(id, {
        id,
        label: id.replace(/[-_]/g, " "),
        assetType: inferAssetType({ id, label: id }, assets),
      });
    }
  }
  return [...byId.values()];
}

export function layoutGraph(nodes: GraphNodeView[], edges: AttackPathEdge[]): NodePosition[] {
  const incoming = new Map<string, number>();
  for (const node of nodes) incoming.set(node.id, 0);
  for (const edge of edges) {
    incoming.set(edge.to, (incoming.get(edge.to) ?? 0) + 1);
  }
  const layer = new Map<string, number>();
  const queue: string[] = [];
  for (const node of nodes) {
    if ((incoming.get(node.id) ?? 0) === 0) {
      layer.set(node.id, 0);
      queue.push(node.id);
    }
  }
  if (queue.length === 0 && nodes[0]) {
    layer.set(nodes[0].id, 0);
    queue.push(nodes[0].id);
  }
  while (queue.length > 0) {
    const id = queue.shift()!;
    const current = layer.get(id) ?? 0;
    for (const edge of edges) {
      if (edge.from !== id) continue;
      const next = current + 1;
      if (!layer.has(edge.to) || layer.get(edge.to)! < next) {
        layer.set(edge.to, next);
        queue.push(edge.to);
      }
    }
  }
  const columns = new Map<number, string[]>();
  for (const node of nodes) {
    const column = layer.get(node.id) ?? 0;
    const list = columns.get(column) ?? [];
    list.push(node.id);
    columns.set(column, list);
  }
  return nodes.map((node) => {
    const column = layer.get(node.id) ?? 0;
    const row = (columns.get(column) ?? []).indexOf(node.id);
    return { id: node.id, x: 48 + column * 260, y: 32 + Math.max(0, row) * 120 };
  });
}
