export class CircuitOpenError extends Error {
  constructor(message = "ai engine circuit breaker is open") {
    super(message);
    this.name = "CircuitOpenError";
  }
}

export class RetryableLlmError extends Error {
  readonly status?: number;
  readonly retryAfterMs?: number;

  constructor(message: string, status?: number, retryAfterMs?: number) {
    super(message);
    this.name = "RetryableLlmError";
    this.status = status;
    this.retryAfterMs = retryAfterMs;
  }
}

export function isRetryableLlmError(error: unknown): boolean {
  if (error instanceof CircuitOpenError) return false;
  if (error instanceof RetryableLlmError) return true;
  if (error && typeof error === "object" && "status" in error) {
    const status = Number((error as { status: unknown }).status);
    return status === 429 || status === 500 || status === 502 || status === 503 || status === 504;
  }
  return false;
}

export interface CircuitBreakerOptions {
  failureThreshold: number;
  resetMs: number;
  now?: () => number;
}

export class CircuitBreaker {
  private failures = 0;
  private openedAt = 0;
  private state: "closed" | "open" | "half_open" = "closed";

  constructor(private readonly options: CircuitBreakerOptions) {}

  get snapshot(): { state: "closed" | "open" | "half_open"; failures: number } {
    return { state: this.state, failures: this.failures };
  }

  async exec<T>(fn: () => Promise<T>): Promise<T> {
    const now = this.options.now ?? Date.now;
    if (this.state === "open") {
      if (now() - this.openedAt >= this.options.resetMs) {
        this.state = "half_open";
      } else {
        throw new CircuitOpenError();
      }
    }
    try {
      const result = await fn();
      this.failures = 0;
      this.state = "closed";
      return result;
    } catch (error: unknown) {
      this.failures += 1;
      if (this.state === "half_open" || this.failures >= this.options.failureThreshold) {
        this.state = "open";
        this.openedAt = now();
      }
      throw error;
    }
  }
}

export interface BackoffOptions {
  maxRetries: number;
  baseMs?: number;
  factor?: number;
  maxMs?: number;
  random?: () => number;
  sleep?: (ms: number) => Promise<void>;
  isRetryable?: (error: unknown) => boolean;
}

export async function withExponentialBackoff<T>(fn: () => Promise<T>, options: BackoffOptions): Promise<T> {
  const baseMs = options.baseMs ?? 200;
  const factor = options.factor ?? 2;
  const maxMs = options.maxMs ?? 8_000;
  const random = options.random ?? Math.random;
  const sleep = options.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
  const isRetryable = options.isRetryable ?? isRetryableLlmError;
  let attempt = 0;
  for (;;) {
    try {
      return await fn();
    } catch (error: unknown) {
      if (attempt >= options.maxRetries || !isRetryable(error)) throw error;
      const retryAfter =
        error instanceof RetryableLlmError && typeof error.retryAfterMs === "number" ? error.retryAfterMs : undefined;
      const exp = Math.min(maxMs, baseMs * factor ** attempt);
      const jitter = Math.round(exp * random());
      await sleep(retryAfter ?? exp + jitter);
      attempt += 1;
    }
  }
}
