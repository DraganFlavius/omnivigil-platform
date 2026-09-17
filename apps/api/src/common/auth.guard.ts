import {
  CanActivate,
  ExecutionContext,
  Injectable,
  UnauthorizedException,
} from "@nestjs/common";
import { AuthService } from "../modules/auth/auth.service";
import type { AuthenticatedPrincipal } from "@omnivigil/core";

@Injectable()
export class AuthGuard implements CanActivate {
  constructor(private readonly auth: AuthService) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<{
      headers: Record<string, string | string[] | undefined>;
      user?: AuthenticatedPrincipal;
      tenantId?: string;
      tenant_id?: string;
      role?: AuthenticatedPrincipal["role"];
    }>();
    const header = headerValue(request.headers.authorization);
    const apiKeyHeader = headerValue(request.headers["x-api-key"]);
    const token = header?.startsWith("Bearer ") ? header.slice("Bearer ".length) : apiKeyHeader;

    if (!token) {
      throw new UnauthorizedException({
        code: "unauthorized",
        message: "missing credentials",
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
