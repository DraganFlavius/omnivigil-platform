import { estimateTokens } from "../chunk.js";
import type { AiEngineConfig } from "../config.js";
import { CircuitBreaker, RetryableLlmError, withExponentialBackoff } from "../resilience.js";
import type { AiProviderName, LLMProvider, LlmUsage, StructuredCompletionRequest } from "../types.js";

function parseJsonPayload(text: string): unknown {
  const trimmed = text.trim();
  const fenced = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const body = fenced?.[1]?.trim() ?? trimmed;
  return JSON.parse(body);
}

function retryAfterMs(header: string | null): number | undefined {
  if (!header) return undefined;
  const seconds = Number(header);
  if (Number.isFinite(seconds)) return Math.max(0, seconds * 1000);
  const date = Date.parse(header);
  if (Number.isFinite(date)) return Math.max(0, date - Date.now());
  return undefined;
}

export class HttpLLMProvider implements LLMProvider {
  readonly name: AiProviderName;
  private readonly breaker: CircuitBreaker;

  constructor(private readonly config: AiEngineConfig) {
    this.name = config.provider;
    this.breaker = new CircuitBreaker({
      failureThreshold: config.circuitFailureThreshold,
      resetMs: config.circuitResetMs,
    });
  }

  async completeStructured<T>(request: StructuredCompletionRequest<T>): Promise<{ value: T; usage: LlmUsage }> {
    const run = async (): Promise<{ value: T; usage: LlmUsage }> => {
      const text = await this.breaker.exec(() => this.completeOnce(request.systemPrompt, request.userPayload));
      try {
        return {
          value: request.schema.parse(parseJsonPayload(text)),
          usage: this.usage(request, text),
        };
      } catch (error: unknown) {
        const repaired = await this.breaker.exec(() =>
          this.completeOnce(
            `${request.systemPrompt}\nYour previous reply was invalid JSON. Return a single JSON object only.`,
            request.userPayload,
          ),
        );
        try {
          return { value: request.schema.parse(parseJsonPayload(repaired)), usage: this.usage(request, repaired) };
        } catch {
          throw error;
        }
      }
    };
    return withExponentialBackoff(run, { maxRetries: this.config.maxRetries });
  }

  private usage(request: StructuredCompletionRequest<unknown>, text: string): LlmUsage {
    return {
      tokensIn: estimateTokens(`${request.systemPrompt}${JSON.stringify(request.userPayload)}`),
      tokensOut: estimateTokens(text),
      model: this.config.model,
      provider: this.name,
    };
  }

  private async completeOnce(systemPrompt: string, userPayload: unknown): Promise<string> {
    const user = `Return JSON only.\n${JSON.stringify(userPayload)}`;
    if (this.name === "anthropic") return this.anthropic(systemPrompt, user);
    return this.openaiCompatible(systemPrompt, user);
  }

  private async openaiCompatible(systemPrompt: string, user: string): Promise<string> {
    const url = `${this.config.baseUrl.replace(/\/$/, "")}/chat/completions`;
    const response = await this.fetchJson(url, {
      Authorization: `Bearer ${this.config.apiKey}`,
    }, {
      model: this.config.model,
      temperature: this.config.temperature,
      response_format: { type: "json_object" },
      messages: [
        { role: "system", content: systemPrompt },
        { role: "user", content: user },
      ],
    });
    const text = response.choices?.[0]?.message?.content;
    if (typeof text !== "string" || text.length === 0) {
      throw new Error("openai-compatible provider returned an empty completion");
    }
    return text;
  }

  private async anthropic(systemPrompt: string, user: string): Promise<string> {
    const url = `${this.config.baseUrl.replace(/\/$/, "")}/v1/messages`;
    const response = await this.fetchJson(
      url,
      {
        "x-api-key": this.config.apiKey,
        "anthropic-version": "2023-06-01",
      },
      {
        model: this.config.model,
        max_tokens: 4096,
        temperature: this.config.temperature,
        system: systemPrompt,
        messages: [{ role: "user", content: user }],
      },
    );
    const block = Array.isArray(response.content) ? response.content.find((item) => item?.type === "text") : undefined;
    const text = block?.text;
    if (typeof text !== "string" || text.length === 0) {
      throw new Error("anthropic provider returned an empty completion");
    }
    return text;
  }

  private async fetchJson(
    url: string,
    headers: Record<string, string>,
    body: unknown,
  ): Promise<{
    choices?: Array<{ message?: { content?: string } }>;
    content?: Array<{ type?: string; text?: string }>;
  }> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.config.requestTimeoutMs);
    try {
      const response = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json", ...headers },
        body: JSON.stringify(body),
        signal: controller.signal,
      });
      if (response.status === 429 || response.status >= 500) {
        throw new RetryableLlmError(`llm http ${response.status}`, response.status, retryAfterMs(response.headers.get("retry-after")));
      }
      if (!response.ok) {
        throw new Error(`llm http ${response.status}`);
      }
      return (await response.json()) as {
        choices?: Array<{ message?: { content?: string } }>;
        content?: Array<{ type?: string; text?: string }>;
      };
    } finally {
      clearTimeout(timer);
    }
  }
}
