import { describe, expect, it } from "vitest";
import { ForbiddenException, UnauthorizedException } from "@nestjs/common";
import { AuthGuard } from "./auth.guard";
import { CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE } from "./session-cookies";
import type { AuthenticatedPrincipal } from "@omnivigil/core";

const principal: AuthenticatedPrincipal = {
  userId: "11111111-1111-4111-8111-111111111111",
  tenantId: "22222222-2222-4222-8222-222222222222",
  email: "o@example.com",
  name: "Owner",
  role: "owner",
  authMethod: "jwt",
};

function context(headers: Record<string, string>, method = "POST") {
  return {
    switchToHttp: () => ({
      getRequest: () => ({ method, headers }),
    }),
  } as never;
}

describe("AuthGuard CSRF", () => {
  const auth = {
    authenticate: async () => principal,
  };
  const guard = new AuthGuard(auth as never);

  it("returns 403 for cookie-auth mutations without X-Omnivigil-CSRF", async () => {
    try {
      await guard.canActivate(context({ cookie: `${SESSION_COOKIE}=tok; ${CSRF_COOKIE}=abc` }));
      throw new Error("expected forbidden");
    } catch (error) {
      expect(error).toBeInstanceOf(ForbiddenException);
      expect((error as ForbiddenException).getStatus()).toBe(403);
    }
  });

  it("allows Bearer API clients without a CSRF header", async () => {
    await expect(guard.canActivate(context({ authorization: "Bearer tok" }))).resolves.toBe(true);
  });

  it("still 401 when credentials are missing", async () => {
    try {
      await guard.canActivate(context({}));
      throw new Error("expected unauthorized");
    } catch (error) {
      expect(error).toBeInstanceOf(UnauthorizedException);
      expect((error as UnauthorizedException).getStatus()).toBe(401);
    }
  });

  it("accepts cookie mutations when CSRF header matches cookie", async () => {
    await expect(
      guard.canActivate(
        context({
          cookie: `${SESSION_COOKIE}=tok; ${CSRF_COOKIE}=abc`,
          [CSRF_HEADER]: "abc",
        }),
      ),
    ).resolves.toBe(true);
  });
});
