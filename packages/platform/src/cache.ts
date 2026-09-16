import { createHash } from "node:crypto";

export type CacheNamespace = "ast" | "deps" | "rpc" | "generic";

interface CacheEntry<T> {
  value: T;
  expiresAt: number;
}

/**
 * Content-addressed TTL cache for AST parses, dependency trees, and on-chain RPC.
 * In-process; production replicas should share via Redis using the same key scheme.
 */
export class AnalysisCache {
  private readonly store = new Map<string, CacheEntry<unknown>>();
  private hits = 0;
  private misses = 0;

  constructor(
    private readonly maxEntries = 2_000,
    private readonly defaultTtlMs = Number(process.env.OMNIVIGIL_CACHE_TTL_MS ?? 3_600_000),
  ) {}

  static hash(parts: string[]): string {
    return createHash("sha256").update(parts.join("\u0000")).digest("hex");
  }

  get<T>(ns: CacheNamespace, key: string): T | undefined {
    const entry = this.store.get(`${ns}:${key}`);
    if (!entry) {
      this.misses += 1;
      return undefined;
    }
    if (entry.expiresAt < Date.now()) {
      this.store.delete(`${ns}:${key}`);
      this.misses += 1;
      return undefined;
    }
    this.hits += 1;
    return entry.value as T;
  }

  set<T>(ns: CacheNamespace, key: string, value: T, ttlMs?: number): void {
    if (this.store.size >= this.maxEntries) {
      const first = this.store.keys().next().value;
      if (first) this.store.delete(first);
    }
    this.store.set(`${ns}:${key}`, {
      value,
      expiresAt: Date.now() + (ttlMs ?? this.defaultTtlMs),
    });
  }

  wrap<T>(ns: CacheNamespace, parts: string[], compute: () => T): T {
    const key = AnalysisCache.hash(parts);
    const cached = this.get<T>(ns, key);
    if (cached !== undefined) return cached;
    const value = compute();
    this.set(ns, key, value);
    return value;
  }

  async wrapAsync<T>(ns: CacheNamespace, parts: string[], compute: () => Promise<T>): Promise<T> {
    const key = AnalysisCache.hash(parts);
    const cached = this.get<T>(ns, key);
    if (cached !== undefined) return cached;
    const value = await compute();
    this.set(ns, key, value);
    return value;
  }

  stats(): { size: number; hits: number; misses: number } {
    return { size: this.store.size, hits: this.hits, misses: this.misses };
  }

  clear(): void {
    this.store.clear();
  }
}

export const sharedAnalysisCache = new AnalysisCache();
