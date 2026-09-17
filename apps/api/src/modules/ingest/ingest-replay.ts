/**
 * In-memory replay cache for HMAC ingest.
 * Multi-replica production must replace this with Redis SETNX + TTL.
 * Do not add Redis in this prompt unless it is already a required runtime.
 */
const REPLAY_TTL_MS = 10 * 60 * 1000;
const seen = new Map<string, number>();

export function ingestReplayKey(keyId: string, ts: number, bodyHash: string): string {
  return `${keyId}:${ts}:${bodyHash}`;
}

export function rememberIngestReplay(key: string, now = Date.now()): boolean {
  pruneIngestReplay(now);
  const exp = seen.get(key);
  if (exp && exp > now) return true;
  seen.set(key, now + REPLAY_TTL_MS);
  return false;
}

export function pruneIngestReplay(now = Date.now()): void {
  for (const [key, exp] of seen) {
    if (exp <= now) seen.delete(key);
  }
}

export function resetIngestReplayForTests(): void {
  seen.clear();
}
