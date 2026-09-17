import type { ParsedContract, ParsedFunction } from "../solidity/ir.js";
import { reachableFunctions } from "../solidity/inheritance.js";
import { functionExternalCalls, isExternallyCallable, isViewLike } from "../static/helpers.js";

export interface CallGraphNode {
  id: string;
  contract: string;
  function: string;
  external: boolean;
}

export interface CallGraphEdge {
  from: string;
  to: string;
  kind: "internal" | "external-call";
}

export interface CallGraph {
  nodes: CallGraphNode[];
  edges: CallGraphEdge[];
}

export function buildCallGraph(contracts: ParsedContract[]): CallGraph {
  const nodes: CallGraphNode[] = [];
  const edges: CallGraphEdge[] = [];
  const fnIndex = new Map<string, ParsedFunction>();
  for (const contract of contracts) {
    for (const fn of reachableFunctions(contract)) {
      const id = `${contract.name}.${fn.name}`;
      fnIndex.set(id, fn);
      nodes.push({
        id,
        contract: contract.name,
        function: fn.name,
        external: isExternallyCallable(fn) && !isViewLike(fn),
      });
    }
  }
  for (const contract of contracts) {
    const fns = reachableFunctions(contract);
    for (const fn of fns) {
      const from = `${contract.name}.${fn.name}`;
      for (const other of fns) {
        if (other.name === fn.name) continue;
        const callName = new RegExp(`\\b${other.name}\\s*\\(`);
        if (callName.test(fn.maskedBody)) {
          edges.push({ from, to: `${contract.name}.${other.name}`, kind: "internal" });
        }
      }
      if (functionExternalCalls(fn, contract).length > 0) {
        const sink = `${contract.name}.${fn.name}#external`;
        if (!nodes.some((n) => n.id === sink)) {
          nodes.push({
            id: sink,
            contract: contract.name,
            function: `${fn.name}(external)`,
            external: true,
          });
        }
        edges.push({ from, to: sink, kind: "external-call" });
      }
    }
  }
  return { nodes, edges };
}

export function entryToSinkPaths(graph: CallGraph, max = 12): Array<{ nodes: string[]; edges: CallGraphEdge[] }> {
  const outgoing = new Map<string, CallGraphEdge[]>();
  for (const edge of graph.edges) {
    const list = outgoing.get(edge.from) ?? [];
    list.push(edge);
    outgoing.set(edge.from, list);
  }
  const entries = graph.nodes.filter((n) => n.external && !n.id.endsWith("#external"));
  const sinks = new Set(graph.nodes.filter((n) => n.id.endsWith("#external")).map((n) => n.id));
  const paths: Array<{ nodes: string[]; edges: CallGraphEdge[] }> = [];

  const walk = (node: string, trail: string[], trailEdges: CallGraphEdge[]) => {
    if (paths.length >= max) return;
    if (sinks.has(node) && trail.length > 1) {
      paths.push({ nodes: [...trail], edges: [...trailEdges] });
      return;
    }
    if (trail.length > 6) return;
    for (const edge of outgoing.get(node) ?? []) {
      if (trail.includes(edge.to)) continue;
      walk(edge.to, [...trail, edge.to], [...trailEdges, edge]);
    }
  };
  for (const entry of entries) {
    walk(entry.id, [entry.id], []);
  }
  return paths;
}
