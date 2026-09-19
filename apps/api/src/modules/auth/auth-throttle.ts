/**
 * Postgres-backed auth throttles for login and invite accept (Prompt 49).
 * Rolling 15-minute windows; failed and successful attempts both count.
 */
import { AppError } from "@omnivigil/core";
import type { Request } from "express";

export const AUTH_THROTTLE_LIMIT = 10;
export const AUTH_THROTTLE_WINDOW_MS = 15 * 60_000;
export const AUTH_THROTTLE_WINDOW_MINUTES = 15;
export const INVITE_TOKEN_PREFIX_LEN = 12;

export type AuthThrottleStore = {
  consume: (key: string) => Promise<{ count: number; windowStart: Date }>;
};

export function clientIpFromRequest(req: Request): string {
  const forwarded = req.headers["x-forwarded-for"];
  if (typeof forwarded === "string" && forwarded.length > 0) {
    return forwarded.split(",")[0]!.trim().slice(0, 64);
  }
  return (req.ip ?? req.socket.remoteAddress ?? "0.0.0.0").slice(0, 64);
}

export function loginIpKey(ip: string): string {
  return `login:ip:${ip.slice(0, 64)}`;
}

export function loginEmailKey(email: string): string {
  return `login:email:${email.trim().toLowerCase().slice(0, 320)}`;
}

export function inviteIpKey(ip: string): string {
  return `invite:ip:${ip.slice(0, 64)}`;
}

export function inviteTokenKey(token: string): string {
  const prefix = token.trim().slice(0, INVITE_TOKEN_PREFIX_LEN);
  return `invite:token:${prefix}`;
}

export async function consumeAuthThrottle(
  store: AuthThrottleStore,
  key: string,
  limit = AUTH_THROTTLE_LIMIT,
  windowMs = AUTH_THROTTLE_WINDOW_MS,
): Promise<void> {
  const row = await store.consume(key);
  if (row.count <= limit) return;
  const elapsed = Date.now() - row.windowStart.getTime();
  const retryAfterSec = Math.max(1, Math.ceil((windowMs - elapsed) / 1000));
  throw new AppError("auth_rate_limited", "auth_rate_limited", { retryAfterSec });
}

export async function assertLoginThrottles(
  store: AuthThrottleStore,
  opts: { ip: string; email: string },
): Promise<void> {
  await consumeAuthThrottle(store, loginIpKey(opts.ip));
  await consumeAuthThrottle(store, loginEmailKey(opts.email));
}

export async function assertInviteAcceptThrottles(
  store: AuthThrottleStore,
  opts: { ip: string; token: string },
): Promise<void> {
  await consumeAuthThrottle(store, inviteIpKey(opts.ip));
  await consumeAuthThrottle(store, inviteTokenKey(opts.token));
}

type QueryRawDb = {
  $queryRaw: (
    query: TemplateStringsArray,
    ...values: unknown[]
  ) => Promise<Array<{ count: number; window_start: Date }>>;
};

export function createPrismaAuthThrottleStore(prisma: QueryRawDb): AuthThrottleStore {
  return {
    async consume(key: string) {
      const rows = await prisma.$queryRaw`
        INSERT INTO auth_throttles ("key", window_start, count, updated_at)
        VALUES (${key}, now(), 1, now())
        ON CONFLICT ("key") DO UPDATE SET
          count = CASE
            WHEN auth_throttles.window_start <= now() - interval '15 minutes' THEN 1
            ELSE auth_throttles.count + 1
          END,
          window_start = CASE
            WHEN auth_throttles.window_start <= now() - interval '15 minutes' THEN now()
            ELSE auth_throttles.window_start
          END,
          updated_at = now()
        RETURNING count, window_start
      `;
      const row = rows[0];
      if (!row) {
        return { count: 1, windowStart: new Date() };
      }
      return {
        count: Number(row.count),
        windowStart: new Date(row.window_start),
      };
    },
  };
}

/** In-memory store for unit tests (no Postgres). */
export function createMemoryAuthThrottleStore(nowMs: () => number = Date.now): AuthThrottleStore & {
  buckets: Map<string, { windowStart: number; count: number }>;
} {
  const buckets = new Map<string, { windowStart: number; count: number }>();
  return {
    buckets,
    async consume(key: string) {
      const now = nowMs();
      const existing = buckets.get(key);
      if (!existing || now - existing.windowStart >= AUTH_THROTTLE_WINDOW_MS) {
        const fresh = { windowStart: now, count: 1 };
        buckets.set(key, fresh);
        return { count: 1, windowStart: new Date(now) };
      }
      existing.count += 1;
      buckets.set(key, existing);
      return { count: existing.count, windowStart: new Date(existing.windowStart) };
    },
  };
}
