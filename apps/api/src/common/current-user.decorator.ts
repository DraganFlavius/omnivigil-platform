import { createParamDecorator, ExecutionContext } from "@nestjs/common";
import type { AuthenticatedPrincipal } from "@omnivigil/core";

export const CurrentUser = createParamDecorator(
  (_data: unknown, ctx: ExecutionContext): AuthenticatedPrincipal => {
    const request = ctx.switchToHttp().getRequest<{ user: AuthenticatedPrincipal }>();
    return request.user;
  },
);
