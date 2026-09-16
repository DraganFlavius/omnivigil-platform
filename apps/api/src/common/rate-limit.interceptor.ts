import {
  CallHandler,
  ExecutionContext,
  Inject,
  Injectable,
  NestInterceptor,
} from "@nestjs/common";
import { AppError, type AuthenticatedPrincipal } from "@omnivigil/core";
import { RateLimiter } from "@omnivigil/platform";
import type { Request, Response } from "express";
import { Observable } from "rxjs";

@Injectable()
export class RateLimitInterceptor implements NestInterceptor {
  constructor(@Inject(RateLimiter) private readonly limiter: RateLimiter) {}

  intercept(context: ExecutionContext, next: CallHandler): Observable<unknown> {
    const http = context.switchToHttp();
    const req = http.getRequest<Request & { user?: AuthenticatedPrincipal }>();
    const res = http.getResponse<Response>();
    const path = req.path ?? "";
    if (
      path === "/health" ||
      path === "/ready" ||
      path === "/metrics" ||
      path === "/docs" ||
      path === "/openapi.json"
    ) {
      return next.handle();
    }
    const routeClass =
      path.includes("/scans") && req.method === "POST"
        ? "scan-create"
        : path.includes("/auth/")
          ? "auth"
          : "default";
    const ip = clientIp(req);
    const decision = this.limiter.check({
      tenantId: req.user?.tenantId,
      userId: req.user?.userId,
      ip,
      routeClass,
    });
    res.setHeader("X-RateLimit-Limit", String(decision.limit));
    res.setHeader("X-RateLimit-Remaining", String(decision.remaining));
    res.setHeader("X-RateLimit-Reset", String(Math.ceil(decision.resetAt / 1000)));
    if (!decision.allowed) {
      const retryAfterSec = Math.max(1, Math.ceil((decision.resetAt - Date.now()) / 1000));
      res.setHeader("Retry-After", String(retryAfterSec));
      throw new AppError("rate_limited", "rate limit exceeded", { retryAfterSec });
    }
    return next.handle();
  }
}

function clientIp(req: Request): string {
  const forwarded = req.headers["x-forwarded-for"];
  if (typeof forwarded === "string" && forwarded.length > 0) {
    return forwarded.split(",")[0]!.trim().slice(0, 64);
  }
  return (req.ip ?? req.socket.remoteAddress ?? "0.0.0.0").slice(0, 64);
}
