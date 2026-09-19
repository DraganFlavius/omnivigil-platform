/** Default operator session: 8 hours. Absolute cap: 24 hours. */
export const SESSION_TTL_DEFAULT_SEC = 28_800;
export const SESSION_TTL_MAX_SEC = 86_400;

export function clampSessionTtlSec(raw: number): number {
  if (!Number.isFinite(raw) || raw < 1) return SESSION_TTL_DEFAULT_SEC;
  return Math.min(Math.floor(raw), SESSION_TTL_MAX_SEC);
}

/**
 * Sliding renewal: re-issue when more than half the absolute TTL has elapsed.
 * Uses iat/exp from the verified JWT (seconds since epoch).
 */
export function sessionNeedsRenewal(
  iat: number | undefined,
  exp: number | undefined,
  nowSec = Math.floor(Date.now() / 1000),
): boolean {
  if (typeof iat !== "number" || typeof exp !== "number") return false;
  const ttl = exp - iat;
  if (ttl <= 0) return false;
  return nowSec - iat >= ttl / 2;
}
