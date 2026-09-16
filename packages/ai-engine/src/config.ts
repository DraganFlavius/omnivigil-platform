import { AI_PROVIDERS, type AiProviderName } from "./types.js";

export interface AiEngineConfig {
  provider: AiProviderName;
  apiKey: string;
  baseUrl: string;
  model: string;
  maxRetries: number;
  circuitFailureThreshold: number;
  circuitResetMs: number;
  maxInputTokens: number;
  requestTimeoutMs: number;
  temperature: number;
}

const DEFAULT_MODELS: Record<AiProviderName, string> = {
  openai: "gpt-4o-mini",
  anthropic: "claude-3-5-haiku-latest",
  local: "llama3.1",
  mock: "mock",
};

const DEFAULT_BASE: Record<AiProviderName, string> = {
  openai: "https://api.openai.com/v1",
  anthropic: "https://api.anthropic.com",
  local: "http://127.0.0.1:11434/v1",
  mock: "",
};

function asProvider(raw: string | undefined): AiProviderName {
  const value = (raw ?? "mock").trim().toLowerCase();
  return (AI_PROVIDERS as readonly string[]).includes(value) ? (value as AiProviderName) : "mock";
}

function intEnv(name: string, fallback: number, min: number, max: number): number {
  const raw = process.env[name];
  if (!raw) return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.round(n)));
}

export function loadAiEngineConfig(env: NodeJS.ProcessEnv = process.env): AiEngineConfig {
  const provider = asProvider(env.OMNIVIGIL_AI_PROVIDER);
  const model = (env.OMNIVIGIL_AI_MODEL ?? "").trim() || DEFAULT_MODELS[provider];
  const baseUrl = (env.OMNIVIGIL_AI_BASE_URL ?? "").trim() || DEFAULT_BASE[provider];
  return {
    provider,
    apiKey: (env.OMNIVIGIL_AI_API_KEY ?? env.OPENAI_API_KEY ?? env.ANTHROPIC_API_KEY ?? "").trim(),
    baseUrl,
    model,
    maxRetries: intEnv("OMNIVIGIL_AI_MAX_RETRIES", 4, 0, 8),
    circuitFailureThreshold: intEnv("OMNIVIGIL_AI_CIRCUIT_FAILURES", 5, 1, 50),
    circuitResetMs: intEnv("OMNIVIGIL_AI_CIRCUIT_RESET_MS", 30_000, 1_000, 300_000),
    maxInputTokens: intEnv("OMNIVIGIL_AI_MAX_INPUT_TOKENS", 6_000, 512, 128_000),
    requestTimeoutMs: intEnv("OMNIVIGIL_AI_TIMEOUT_MS", 30_000, 1_000, 120_000),
    temperature: Number(env.OMNIVIGIL_AI_TEMPERATURE ?? 0) || 0,
  };
}
