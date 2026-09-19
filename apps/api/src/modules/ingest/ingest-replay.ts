/**
 * Postgres-backed HMAC ingest replay window (10 minutes).
 * Shared across API replicas. Worker GC deletes expired rows (LIMIT 1000);
 * claim also prunes cheaply at the start of each insert.
 */
import { Prisma } from "@prisma/client";
import { isUniqueViolation } from "../../common/http";

export const INGEST_REPLAY_TTL_MINUTES = 10;

export type IngestReplayStore = {
  $executeRaw: (query: TemplateStringsArray, ...values: unknown[]) => Promise<unknown>;
  ingestReplay: {
    create: (args: {
      data: { keyId: string; ts: bigint; bodyHash: string };
    }) => Promise<unknown>;
  };
};

/** @returns true if this (keyId, ts, bodyHash) was already seen within the TTL window. */
export async function claimIngestReplay(
  db: IngestReplayStore,
  opts: { keyId: string; ts: number; bodyHash: string },
): Promise<boolean> {
  await db.$executeRaw`
    DELETE FROM ingest_replays
    WHERE created_at < now() - interval '10 minutes'
  `;
  try {
    await db.ingestReplay.create({
      data: {
        keyId: opts.keyId,
        ts: BigInt(opts.ts),
        bodyHash: opts.bodyHash,
      },
    });
    return false;
  } catch (error) {
    if (isUniqueViolation(error)) return true;
    throw error;
  }
}

/** Test helper: build a PrismaClientKnownRequestError P2002. */
export function uniqueViolationForTests(): Prisma.PrismaClientKnownRequestError {
  return new Prisma.PrismaClientKnownRequestError("Unique constraint failed", {
    code: "P2002",
    clientVersion: "test",
  });
}
