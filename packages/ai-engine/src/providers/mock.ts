import { estimateTokens } from "../chunk.js";
import { heuristicFor } from "../heuristic.js";
import type { AgentName, LLMProvider, LlmUsage, StructuredCompletionRequest } from "../types.js";

export type MockHandler = (payload: unknown) => unknown;

export class MockLLMProvider implements LLMProvider {
  readonly name = "mock" as const;

  constructor(private readonly handlers: Partial<Record<AgentName, MockHandler>> = {}) {}

  async completeStructured<T>(request: StructuredCompletionRequest<T>): Promise<{ value: T; usage: LlmUsage }> {
    const handler = this.handlers[request.agent];
    const raw = handler ? handler(request.userPayload) : heuristicFor(request.agent, request.userPayload);
    const value = request.schema.parse(raw);
    const encoded = JSON.stringify(raw);
    return {
      value,
      usage: {
        tokensIn: estimateTokens(JSON.stringify(request.userPayload)),
        tokensOut: estimateTokens(encoded),
        model: "mock",
        provider: "mock",
      },
    };
  }
}
