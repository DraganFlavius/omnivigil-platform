export interface RateLimitDecision {
  allowed: boolean;
  limit: number;
  remaining: number;
  resetAt: number;
}

interface Bucket {
  tokens: number;
  updatedAt: number;
}

export interface RateLimitConfig {
  tenantPerMinute: number;
  userPerMinute: number;
  ipPerMinute: number;
  scanCreatePerMinute: number;
}

export const DEFAULT_RATE_LIMITS: RateLimitConfig = {
  tenantPerMinute: Number(process.env.OMNIVIGIL_RATE_LIMIT_TENANT_PER_MIN ?? 300),
  userPerMinute: Number(process.env.OMNIVIGIL_RATE_LIMIT_USER_PER_MIN ?? 120),
  ipPerMinute: Number(process.env.OMNIVIGIL_RATE_LIMIT_IP_PER_MIN ?? 60),
  scanCreatePerMinute: Number(process.env.OMNIVIGIL_RATE_LIMIT_SCAN_PER_MIN ?? 20),
};

/**
 * Token-bucket limiter. Keys are tenant / user / IP / route class.
 * Replace the in-memory map with Redis INCR/EXPIRE in multi-replica production.
 */
export class RateLimiter {
  private readonly buckets = new Map<string, Bucket>();

  constructor(private readonly config: RateLimitConfig = DEFAULT_RATE_LIMITS) {}

  take(key: string, limitPerMinute: number, now = Date.now()): RateLimitDecision {
    const refillPerMs = limitPerMinute / 60_000;
    const bucket = this.buckets.get(key) ?? { tokens: limitPerMinute, updatedAt: now };
    const elapsed = Math.max(0, now - bucket.updatedAt);
    bucket.tokens = Math.min(limitPerMinute, bucket.tokens + elapsed * refillPerMs);
    bucket.updatedAt = now;
    if (bucket.tokens < 1) {
      this.buckets.set(key, bucket);
      const wait = (1 - bucket.tokens) / refillPerMs;
      return { allowed: false, limit: limitPerMinute, remaining: 0, resetAt: now + Math.ceil(wait) };
    }
    bucket.tokens -= 1;
    this.buckets.set(key, bucket);
    return {
      allowed: true,
      limit: limitPerMinute,
      remaining: Math.floor(bucket.tokens),
      resetAt: now + 60_000,
    };
  }

  check(input: {
    tenantId?: string;
    userId?: string;
    ip: string;
    routeClass: "default" | "scan-create" | "auth";
  }): RateLimitDecision {
    const ip = this.take(`ip:${input.ip}`, this.config.ipPerMinute);
    if (!ip.allowed) return ip;
    if (input.tenantId) {
      const tenant = this.take(`tenant:${input.tenantId}`, this.config.tenantPerMinute);
      if (!tenant.allowed) return tenant;
    }
    if (input.userId) {
      const user = this.take(`user:${input.userId}`, this.config.userPerMinute);
      if (!user.allowed) return user;
    }
    if (input.routeClass === "scan-create" && input.tenantId) {
      const scans = this.take(`scan:${input.tenantId}`, this.config.scanCreatePerMinute);
      if (!scans.allowed) return scans;
    }
    if (input.routeClass === "auth") {
      const auth = this.take(`auth:${input.ip}`, Math.min(30, this.config.ipPerMinute));
      if (!auth.allowed) return auth;
    }
    return ip;
  }
}

export const sharedRateLimiter = new RateLimiter();
