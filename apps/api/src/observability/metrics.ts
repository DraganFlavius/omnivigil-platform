import { Registry, collectDefaultMetrics, Counter, Gauge, Histogram } from "prom-client";

/** Process-local registry. Labels never include tenant, user, or finding payload. */
export const metricsRegistry = new Registry();
metricsRegistry.setDefaultLabels({
  service: process.env.OTEL_SERVICE_NAME ?? "omnivigil-api",
});

if (process.env.NODE_ENV !== "test") {
  collectDefaultMetrics({ register: metricsRegistry });
}

export const scanDurationSeconds = new Histogram({
  name: "omnivigil_scan_duration_seconds",
  help: "Scan execution duration in seconds (owner-only analysis; no exploit execution).",
  labelNames: ["engine", "status"],
  buckets: [1, 5, 15, 30, 60, 120, 300, 600, 1200],
  registers: [metricsRegistry],
});

export const findingsIdentifiedTotal = new Counter({
  name: "omnivigil_findings_identified_total",
  help: "Findings persisted, grouped by severity and engine family.",
  labelNames: ["severity", "engine"],
  registers: [metricsRegistry],
});

export const scanQueueDepth = new Gauge({
  name: "omnivigil_scan_queue_depth",
  help: "Queued scans waiting for a worker (Postgres queue; Redis used for KEDA when configured).",
  registers: [metricsRegistry],
});

export const scanQueueLatencySeconds = new Histogram({
  name: "omnivigil_scan_queue_latency_seconds",
  help: "Time a scan spent queued before a worker started execution.",
  buckets: [0.25, 1, 5, 15, 30, 60, 120, 300, 600],
  registers: [metricsRegistry],
});

export const workersActive = new Gauge({
  name: "omnivigil_workers_active",
  help: "Scans currently executing in this process.",
  registers: [metricsRegistry],
});

export const aiAgentTokensTotal = new Counter({
  name: "omnivigil_ai_agent_tokens_total",
  help: "Estimated local-agent token consumption (character/4 heuristic; not billed LLM tokens).",
  labelNames: ["agent"],
  registers: [metricsRegistry],
});

export const aiAgentLatencySeconds = new Histogram({
  name: "omnivigil_ai_agent_latency_seconds",
  help: "Local AI-agent refinement latency in seconds.",
  labelNames: ["agent"],
  buckets: [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1],
  registers: [metricsRegistry],
});

export function observeScan(engine: string, status: "succeeded" | "failed", durationSec: number): void {
  scanDurationSeconds.observe({ engine, status }, durationSec);
}

export function observeQueueWait(durationSec: number): void {
  scanQueueLatencySeconds.observe(durationSec);
}

export function setQueueDepth(depth: number): void {
  scanQueueDepth.set(Math.max(0, depth));
}

export function recordFinding(severity: string, engine: string): void {
  findingsIdentifiedTotal.inc({ severity, engine });
}

export function recordAiAgent(agent: string, tokens: number, durationSec: number): void {
  if (tokens > 0) aiAgentTokensTotal.inc({ agent }, tokens);
  aiAgentLatencySeconds.observe({ agent }, durationSec);
}

export async function renderPrometheus(): Promise<string> {
  return metricsRegistry.metrics();
}

export function prometheusContentType(): string {
  return metricsRegistry.contentType;
}
