const WINDOW_MS = 60_000;
const LIMIT = 30;
const hits = new Map<string, number[]>();

export function allowIngestKeyRate(keyId: string, now = Date.now()): boolean {
  const recent = (hits.get(keyId) ?? []).filter((t) => now - t < WINDOW_MS);
  if (recent.length >= LIMIT) {
    hits.set(keyId, recent);
    return false;
  }
  recent.push(now);
  hits.set(keyId, recent);
  return true;
}

export function resetIngestKeyRateForTests(): void {
  hits.clear();
}
