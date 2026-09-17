import {
  CanActivate,
  ExecutionContext,
  ForbiddenException,
  Injectable,
  UnauthorizedException,
} from "@nestjs/common";
import { AuthService } from "../modules/auth/auth.service";
import type { AuthenticatedPrincipal } from "@omnivigil/core";
import {
  CSRF_COOKIE,
  CSRF_HEADER,
  SESSION_COOKIE,
  csrfMatches,
  csrfRequired,
  parseCookieHeader,
} from "./session-cookies";

@Injectable()
export class AuthGuard implements CanActivate {
  constructor(private readonly auth: AuthService) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<{
      method: string;
      headers: Record<string, string | string[] | undefined>;
      user?: AuthenticatedPrincipal;
      tenantId?: string;
      tenant_id?: string;
      role?: AuthenticatedPrincipal["role"];
    }>();
    const header = headerValue(request.headers.authorization);
    const apiKeyHeader = headerValue(request.headers["x-api-key"]);
    const cookieHeader = headerValue(request.headers.cookie);
    const sessionCookie = parseCookieHeader(cookieHeader, SESSION_COOKIE);
    const bearer = header?.startsWith("Bearer ") ? header.slice("Bearer ".length) : undefined;
    const token = bearer ?? apiKeyHeader ?? sessionCookie;
    const usedBearerOrApiKey = Boolean(bearer || apiKeyHeader);

    if (!token) {
      throw new UnauthorizedException({
        code: "unauthorized",
        message: "missing credentials",
      });
    }

    if (
      csrfRequired(request.method, usedBearerOrApiKey, Boolean(sessionCookie)) &&
      !csrfMatches(headerValue(request.headers[CSRF_HEADER]), parseCookieHeader(cookieHeader, CSRF_COOKIE))
    ) {
      throw new ForbiddenException({
        code: "forbidden",
        message: "csrf token mismatch",
      });
    }

    request.user = await this.auth.authenticate(token);
    request.tenantId = request.user.tenantId;
    request.tenant_id = request.user.tenantId;
    request.role = request.user.role;
    return true;
  }
}

function headerValue(value: string | string[] | undefined): string | undefined {
  if (Array.isArray(value)) {
    return value[0];
  }
  return value;
}
