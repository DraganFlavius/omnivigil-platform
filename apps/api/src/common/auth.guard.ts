import {
  CanActivate,
  ExecutionContext,
  ForbiddenException,
  Injectable,
  UnauthorizedException,
} from "@nestjs/common";
import { JwtService } from "@nestjs/jwt";
import type { AuthenticatedPrincipal } from "@omnivigil/core";
import type { Request, Response } from "express";
import { AuthService } from "../modules/auth/auth.service";
import {
  CSRF_COOKIE,
  CSRF_HEADER,
  SESSION_COOKIE,
  attachSessionCookies,
  csrfMatches,
  csrfRequired,
  newCsrfToken,
  parseCookieHeader,
} from "./session-cookies";
import { sessionNeedsRenewal } from "./session-ttl";

type AuthedRequest = Request & {
  user?: AuthenticatedPrincipal;
  tenantId?: string;
  tenant_id?: string;
  role?: AuthenticatedPrincipal["role"];
};

@Injectable()
export class AuthGuard implements CanActivate {
  constructor(
    private readonly auth: AuthService,
    private readonly jwt: JwtService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const http = context.switchToHttp();
    const request = http.getRequest<AuthedRequest>();
    const response = http.getResponse<Response>();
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

    await this.maybeSlideSession(request, response, token, apiKeyHeader);
    return true;
  }

  private async maybeSlideSession(
    request: AuthedRequest,
    response: Response,
    token: string,
    apiKeyHeader: string | undefined,
  ): Promise<void> {
    if (apiKeyHeader || request.user?.authMethod !== "jwt") return;
    const claims = this.jwt.decode(token) as { iat?: number; exp?: number } | null;
    if (!claims || !sessionNeedsRenewal(claims.iat, claims.exp)) return;
    if (!request.user) return;
    const renewed = await this.auth.renewSession(request.user);
    const csrf =
      parseCookieHeader(headerValue(request.headers.cookie), CSRF_COOKIE) ?? newCsrfToken();
    attachSessionCookies(response, renewed.accessToken, renewed.expiresIn, csrf);
  }
}

function headerValue(value: string | string[] | undefined): string | undefined {
  if (Array.isArray(value)) {
    return value[0];
  }
  return value;
}
