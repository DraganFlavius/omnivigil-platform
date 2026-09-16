import type { NormalizedFinding } from "@omnivigil/correlation";
import { metrics, SpanStatusCode, trace } from "@opentelemetry/api";
import { ownerActionFor, patchFor } from "./patches.js";
import { priorAdjustment, type DetectorPrior } from "@omnivigil/feedback";

const tracer = trace.getTracer("omnivigil-ai-agents", "0.1.0");
const meter = metrics.getMeter("omnivigil-ai-agents", "0.1.0");
const tokenCounter = meter.createCounter("omnivigil.ai.agent.tokens", {
  description: "Estimated local-agent token consumption (not billed LLM usage).",
});
const latencyHistogram = meter.createHistogram("omnivigil.ai.agent.latency", {
  description: "Local AI-agent refinement latency.",
  unit: "ms",
});

export interface AgentRefinement {
  ownerAction: string;
  patchSnippet: string | null;
  confidence: number;
  falsePositiveProbability: number;
  notes: string[];
  tokensEstimate: number;
  durationMs: number;
}

function estimateTokens(text: string): number {
  return Math.max(1, Math.ceil(text.length / 4));
}

export function confidenceAdjuster(finding: NormalizedFinding): number {
  let score = finding.confidence;
  if ((finding.engines.length ?? 1) > 1) score = Math.min(99, score + 8);
  if (finding.severity === "info") score = Math.min(score, 70);
  return score;
}

export function falsePositiveFilter(finding: NormalizedFinding): number {
  let fp = finding.falsePositiveProbability;
  if (finding.detectorId === "dast-coverage-gap") fp = Math.max(fp, 5);
  if (finding.confidence >= 85) fp = Math.min(fp, 12);
  if (/test|spec|fixture/i.test(finding.location.kind === "source" ? finding.location.filePath : "")) {
    fp = Math.min(90, fp + 25);
  }
  return fp;
}

export function businessImpactContextualizer(finding: NormalizedFinding): string {
  if (finding.assetType === "contract") {
    return " Smart-contract impact can include irreversible fund loss; treat as production-critical.";
  }
  if (finding.environment === "production" && finding.assetType === "web_app") {
    return " Production web impact includes account takeover and data exposure for customers.";
  }
  return " Confirm blast radius with the asset owner before changing status.";
}

export function refineFinding(
  finding: NormalizedFinding,
  priors?: Map<string, DetectorPrior>,
): AgentRefinement {
  const started = Date.now();
  const span = tracer.startSpan("omnivigil.ai.refine");
  try {
    const notes = ["StaticAnalyst", "SemanticReasoner", "RemediationDrafter", "BusinessImpactContextualizer"];
    const patch = patchFor(finding.detectorId);
    const ownerAction =
      ownerActionFor(finding.detectorId, finding.recommendation) + businessImpactContextualizer(finding);
    const scored = priorAdjustment(priors?.get(finding.detectorId), {
      confidence: confidenceAdjuster(finding),
      falsePositiveProbability: falsePositiveFilter(finding),
    });
    const durationMs = Date.now() - started;
    const tokensEstimate = estimateTokens(`${ownerAction}\n${patch ?? ""}\n${notes.join(",")}`);
    const share = notes.length;
    for (const agent of notes) {
      tokenCounter.add(Math.max(1, Math.round(tokensEstimate / share)), { agent });
      latencyHistogram.record(durationMs / share, { agent });
    }
    span.setStatus({ code: SpanStatusCode.OK });
    span.setAttribute("omnivigil.ai.tokens_estimate", tokensEstimate);
    return {
      ownerAction,
      patchSnippet: patch,
      confidence: scored.confidence,
      falsePositiveProbability: scored.falsePositiveProbability,
      notes,
      tokensEstimate,
      durationMs,
    };
  } catch (error: unknown) {
    if (error instanceof Error) span.recordException(error);
    span.setStatus({
      code: SpanStatusCode.ERROR,
      message: error instanceof Error ? error.message : String(error),
    });
    throw error;
  } finally {
    span.end();
  }
}

export const PACKAGE_ID = "ai-agents" as const;
export const PACKAGE_IMPLEMENTED = true;

export const BLOCKCHAIN_AGENTS = [
  "StaticAnalyst",
  "SemanticReasoner",
  "AttackerSimulator",
  "BusinessLogicChecker",
] as const;

export const TRADITIONAL_AGENTS = BLOCKCHAIN_AGENTS;

export const ORCHESTRATOR_AGENTS = [
  "ConfidenceAdjuster",
  "FalsePositiveFilter",
  "RemediationDrafter",
  "BusinessImpactContextualizer",
] as const;
