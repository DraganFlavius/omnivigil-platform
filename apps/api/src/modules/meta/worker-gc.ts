/**
 * TTL cleanup for session_revocations and ingest_replays (Prompt 48).
 * Runs on the worker tick — not a separate service. Failures must not crash the worker.
 */
import { Prisma } from "@prisma/client";

export const GC_BATCH_LIMIT = 1000;
export const DEFAULT_GC_MS = 60_000;
export const INGEST_REPLAY_GC_MINUTES = 10;

export type WorkerGcStore = {
  deleteExpiredSessionRevocations: (limit: number) => Promise<number>;
  deleteExpiredIngestReplays: (limit: number, olderThanMinutes: number) => Promise<number>;
  markGcComplete?: (at: Date) => Promise<void>;
};

export type WorkerGcResult = {
  revocationsDeleted: number;
  replaysDeleted: number;
  gcLastAt: Date;
};

export function resolveGcIntervalMs(raw = process.env.OMNIVIGIL_GC_MS): number {
  const n = Number(raw ?? DEFAULT_GC_MS);
  if (!Number.isFinite(n) || n < 1_000) return DEFAULT_GC_MS;
  return Math.min(n, 3_600_000);
}

export async function runWorkerGc(store: WorkerGcStore): Promise<WorkerGcResult> {
  const revocationsDeleted = await store.deleteExpiredSessionRevocations(GC_BATCH_LIMIT);
  const replaysDeleted = await store.deleteExpiredIngestReplays(GC_BATCH_LIMIT, INGEST_REPLAY_GC_MINUTES);
  const gcLastAt = new Date();
  if (store.markGcComplete) {
    await store.markGcComplete(gcLastAt);
  }
  return { revocationsDeleted, replaysDeleted, gcLastAt };
}

/**
 * Heartbeat first; GC errors are swallowed by onGcError so the tick stays alive.
 */
export async function runWorkerHeartbeatThenGc(opts: {
  heartbeat: () => Promise<void>;
  gc: () => Promise<unknown>;
  onGcError?: (error: unknown) => void;
}): Promise<void> {
  await opts.heartbeat();
  try {
    await opts.gc();
  } catch (error) {
    opts.onGcError?.(error);
  }
}

type RawDb = {
  $executeRaw: (query: TemplateStringsArray | Prisma.Sql, ...values: unknown[]) => Promise<unknown>;
  workerHeartbeat?: {
    update: (args: {
      where: { id: string };
      data: { gcLastAt: Date };
    }) => Promise<unknown>;
  };
};

export function createPrismaWorkerGcStore(prisma: RawDb, workerId = "default"): WorkerGcStore {
  return {
    async deleteExpiredSessionRevocations(_limit) {
      const result = await prisma.$executeRaw`
        DELETE FROM session_revocations
        WHERE jti IN (
          SELECT jti FROM session_revocations
          WHERE expires_at < now()
          LIMIT 1000
        )
      `;
      return typeof result === "number" ? result : Number(result ?? 0);
    },
    async deleteExpiredIngestReplays(_limit, _olderThanMinutes) {
      const result = await prisma.$executeRaw`
        DELETE FROM ingest_replays
        WHERE (key_id, ts, body_hash) IN (
          SELECT key_id, ts, body_hash FROM ingest_replays
          WHERE created_at < now() - interval '10 minutes'
          LIMIT 1000
        )
      `;
      return typeof result === "number" ? result : Number(result ?? 0);
    },
    async markGcComplete(at) {
      if (!prisma.workerHeartbeat) return;
      await prisma.workerHeartbeat.update({
        where: { id: workerId },
        data: { gcLastAt: at },
      });
    },
  };
}

/** In-memory store for unit tests (no Postgres). */
export function createMemoryWorkerGcStore(seed?: {
  revocations?: Array<{ jti: string; expiresAt: Date }>;
  replays?: Array<{ keyId: string; ts: bigint; bodyHash: string; createdAt: Date }>;
}): WorkerGcStore & {
  revocations: Array<{ jti: string; expiresAt: Date }>;
  replays: Array<{ keyId: string; ts: bigint; bodyHash: string; createdAt: Date }>;
  gcLastAt: Date | null;
} {
  const state = {
    revocations: [...(seed?.revocations ?? [])],
    replays: [...(seed?.replays ?? [])],
    gcLastAt: null as Date | null,
  };
  return {
    get revocations() {
      return state.revocations;
    },
    get replays() {
      return state.replays;
    },
    get gcLastAt() {
      return state.gcLastAt;
    },
    async deleteExpiredSessionRevocations(limit) {
      const now = Date.now();
      const expired = state.revocations.filter((r) => r.expiresAt.getTime() < now);
      const victimIds = new Set(expired.slice(0, limit).map((r) => r.jti));
      const before = state.revocations.length;
      state.revocations = state.revocations.filter((r) => !victimIds.has(r.jti));
      return before - state.revocations.length;
    },
    async deleteExpiredIngestReplays(limit, olderThanMinutes) {
      const cutoff = Date.now() - olderThanMinutes * 60_000;
      const expired = state.replays.filter((r) => r.createdAt.getTime() < cutoff);
      const victims = new Set(
        expired.slice(0, limit).map((r) => `${r.keyId}:${r.ts}:${r.bodyHash}`),
      );
      const before = state.replays.length;
      state.replays = state.replays.filter((r) => !victims.has(`${r.keyId}:${r.ts}:${r.bodyHash}`));
      return before - state.replays.length;
    },
    async markGcComplete(at) {
      state.gcLastAt = at;
    },
  };
}
