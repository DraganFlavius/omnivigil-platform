import { SpanStatusCode, trace } from "@opentelemetry/api";
import { emitAudit, type AuditSink } from "./audit.js";
import { heuristicFor } from "./heuristic.js";
import { SYSTEM_PROMPTS } from "./prompts.js";
import {
  attackerSimulatorOutputSchema,
  remediationOutputSchema,
  semanticReasonerOutputSchema,
  staticAnalystOutputSchema,
  type AttackerSimulatorOutput,
  type RemediationOutput,
  type SemanticReasonerOutput,
  type StaticAnalystOutput,
} from "./schemas.js";
import type { AgentName, LLMProvider, LlmUsage, RawFinding } from "./types.js";

const tracer = trace.getTracer("omnivigil-ai-engine", "0.1.0");

export interface AgentRunContext {
  scanId: string;
  provider: LLMProvider;
  onAudit?: AuditSink;
  now?: () => Date;
}

export interface AgentPayload {
  findings: Array<RawFinding & { key: string }>;
  documentation?: string;
  contextExcerpt?: string;
}

async function invoke<T>(
  agent: AgentName,
  schema: { parse: (data: unknown) => T },
  payload: AgentPayload,
  ctx: AgentRunContext,
  fallback: () => T,
): Promise<{ value: T; usage: LlmUsage }> {
  return tracer.startActiveSpan(`omnivigil.ai.${agent}`, async (span) => {
    try {
      const result = await ctx.provider.completeStructured({
        agent,
        systemPrompt: SYSTEM_PROMPTS[agent],
        userPayload: payload,
        schema,
      });
      span.setStatus({ code: SpanStatusCode.OK });
      span.setAttribute("omnivigil.ai.tokens_in", result.usage.tokensIn);
      span.setAttribute("omnivigil.ai.tokens_out", result.usage.tokensOut);
      emitAudit(ctx.onAudit, {
        at: (ctx.now?.() ?? new Date()).toISOString(),
        scanId: ctx.scanId,
        agent,
        decision: "completed",
        reasoning: `${agent} produced a schema-valid structured response.`,
        tokensIn: result.usage.tokensIn,
        tokensOut: result.usage.tokensOut,
        model: result.usage.model,
        provider: result.usage.provider,
      });
      return result;
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      if (error instanceof Error) span.recordException(error);
      span.setStatus({ code: SpanStatusCode.ERROR, message });
      const value = fallback();
      emitAudit(ctx.onAudit, {
        at: (ctx.now?.() ?? new Date()).toISOString(),
        scanId: ctx.scanId,
        agent,
        decision: "heuristic_fallback",
        reasoning: `LLM structured output failed (${message}). Applied deterministic owner-safe heuristic.`,
        tokensIn: 0,
        tokensOut: 0,
        model: "heuristic",
        provider: ctx.provider.name,
      });
      return {
        value,
        usage: { tokensIn: 0, tokensOut: 0, model: "heuristic", provider: ctx.provider.name },
      };
    } finally {
      span.end();
    }
  });
}

export class StaticAnalyst {
  constructor(private readonly ctx: AgentRunContext) {}

  run(payload: AgentPayload): Promise<{ value: StaticAnalystOutput; usage: LlmUsage }> {
    return invoke("StaticAnalyst", staticAnalystOutputSchema, payload, this.ctx, () =>
      heuristicFor("StaticAnalyst", payload) as StaticAnalystOutput,
    );
  }
}

export class SemanticReasoner {
  constructor(private readonly ctx: AgentRunContext) {}

  run(payload: AgentPayload): Promise<{ value: SemanticReasonerOutput; usage: LlmUsage }> {
    return invoke("SemanticReasoner", semanticReasonerOutputSchema, payload, this.ctx, () =>
      heuristicFor("SemanticReasoner", payload) as SemanticReasonerOutput,
    );
  }
}

export class AttackerSimulator {
  constructor(private readonly ctx: AgentRunContext) {}

  run(payload: AgentPayload): Promise<{ value: AttackerSimulatorOutput; usage: LlmUsage }> {
    return invoke("AttackerSimulator", attackerSimulatorOutputSchema, payload, this.ctx, () =>
      heuristicFor("AttackerSimulator", payload) as AttackerSimulatorOutput,
    );
  }
}

export class BusinessLogicChecker {
  constructor(private readonly ctx: AgentRunContext) {}

  run(payload: AgentPayload): Promise<{ value: RemediationOutput; usage: LlmUsage }> {
    return invoke("BusinessLogicChecker", remediationOutputSchema, payload, this.ctx, () =>
      heuristicFor("BusinessLogicChecker", payload) as RemediationOutput,
    );
  }
}
