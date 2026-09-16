import type { AiEngineConfig } from "./config.js";
import { HttpLLMProvider } from "./providers/http.js";
import { MockLLMProvider } from "./providers/mock.js";
import type { LLMProvider } from "./types.js";

export function createLLMProvider(config: AiEngineConfig): LLMProvider {
  if (config.provider === "mock") {
    return new MockLLMProvider();
  }
  if ((config.provider === "openai" || config.provider === "anthropic") && !config.apiKey) {
    return new MockLLMProvider();
  }
  return new HttpLLMProvider(config);
}

export { MockLLMProvider } from "./providers/mock.js";
export { HttpLLMProvider } from "./providers/http.js";
