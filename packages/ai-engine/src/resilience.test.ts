import { describe, expect, it } from "vitest";
import { CircuitBreaker, CircuitOpenError, RetryableLlmError, withExponentialBackoff } from "./resilience.js";

describe("LLM resilience", () => {
  it("retries retryable failures with exponential backoff", async () => {
    let calls = 0;
    const sleeps: number[] = [];
    const value = await withExponentialBackoff(
      async () => {
        calls += 1;
        if (calls < 3) throw new RetryableLlmError("rate limited", 429, 5);
        return "ok";
      },
      {
        maxRetries: 4,
        baseMs: 10,
        random: () => 0,
        sleep: async (ms) => {
          sleeps.push(ms);
        },
      },
    );
    expect(value).toBe("ok");
    expect(calls).toBe(3);
    expect(sleeps[0]).toBe(5);
  });

  it("opens the circuit after consecutive failures and rejects immediately", async () => {
    const breaker = new CircuitBreaker({ failureThreshold: 2, resetMs: 60_000, now: () => 1_000 });
    await expect(breaker.exec(async () => { throw new Error("boom"); })).rejects.toThrow("boom");
    await expect(breaker.exec(async () => { throw new Error("boom"); })).rejects.toThrow("boom");
    expect(breaker.snapshot.state).toBe("open");
    await expect(breaker.exec(async () => "never")).rejects.toBeInstanceOf(CircuitOpenError);
  });
});
