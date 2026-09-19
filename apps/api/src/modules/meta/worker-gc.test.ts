import { describe, expect, it, vi } from "vitest";
import {
  createMemoryWorkerGcStore,
  resolveGcIntervalMs,
  runWorkerGc,
  runWorkerHeartbeatThenGc,
  DEFAULT_GC_MS,
  GC_BATCH_LIMIT,
} from "./worker-gc";

describe("worker GC", () => {
  it("deletes expired revocations and old ingest replays; keeps fresh rows", async () => {
    const now = Date.now();
    const store = createMemoryWorkerGcStore({
      revocations: [
        { jti: "11111111-1111-4111-8111-111111111111", expiresAt: new Date(now - 60_000) },
        { jti: "22222222-2222-4222-8222-222222222222", expiresAt: new Date(now + 3_600_000) },
      ],
      replays: [
        {
          keyId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
          ts: 1n,
          bodyHash: "a".repeat(64),
          createdAt: new Date(now - 11 * 60_000),
        },
        {
          keyId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
          ts: 2n,
          bodyHash: "b".repeat(64),
          createdAt: new Date(now - 60_000),
        },
      ],
    });

    const result = await runWorkerGc(store);
    expect(result.revocationsDeleted).toBe(1);
    expect(result.replaysDeleted).toBe(1);
    expect(store.revocations.map((r) => r.jti)).toEqual([
      "22222222-2222-4222-8222-222222222222",
    ]);
    expect(store.replays.map((r) => r.keyId)).toEqual([
      "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    ]);
    expect(store.gcLastAt).toBeInstanceOf(Date);
  });

  it("caps each delete at 1000 rows", async () => {
    const now = Date.now();
    const revocations = Array.from({ length: 1005 }, (_, i) => ({
      jti: `00000000-0000-4000-8000-${String(i).padStart(12, "0")}`,
      expiresAt: new Date(now - 1),
    }));
    const store = createMemoryWorkerGcStore({ revocations });
    const first = await runWorkerGc(store);
    expect(first.revocationsDeleted).toBe(GC_BATCH_LIMIT);
    expect(store.revocations).toHaveLength(5);
    const second = await runWorkerGc(store);
    expect(second.revocationsDeleted).toBe(5);
    expect(store.revocations).toHaveLength(0);
  });

  it("heartbeat still runs when GC throws", async () => {
    const heartbeat = vi.fn(async () => undefined);
    const onGcError = vi.fn();
    await runWorkerHeartbeatThenGc({
      heartbeat,
      gc: async () => {
        throw new Error("delete failed");
      },
      onGcError,
    });
    expect(heartbeat).toHaveBeenCalledTimes(1);
    expect(onGcError).toHaveBeenCalledTimes(1);
    expect(String(onGcError.mock.calls[0]?.[0])).toMatch(/delete failed/);
  });

  it("resolveGcIntervalMs defaults to 60s", () => {
    expect(resolveGcIntervalMs(undefined)).toBe(DEFAULT_GC_MS);
    expect(resolveGcIntervalMs("60000")).toBe(60_000);
    expect(resolveGcIntervalMs("500")).toBe(DEFAULT_GC_MS);
  });
});
