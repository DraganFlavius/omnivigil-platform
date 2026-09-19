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
  const cookies: Array<{ name: string; value: string; opts: Record<string, unknown> }> = [];
  return {
    cookies,
    switchToHttp: () => ({
      getRequest: () => ({ method, headers }),
      getResponse: () => ({
        cookie: (name: string, value: string, opts: Record<string, unknown>) => {
          cookies.push({ name, value, opts });
        },
      }),
    }),
  } as never;
}

describe("AuthGuard CSRF", () => {
  const auth = {
    authenticate: async () => principal,
    renewSession: async () => {
      throw new Error("renew should not run without half-TTL");
    },
  };
  const jwt = { decode: () => null };
  const guard = new AuthGuard(auth as never, jwt as never);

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

describe("AuthGuard sliding session", () => {
  it("re-issues Set-Cookie on GET when more than half the TTL has elapsed", async () => {
    const now = Math.floor(Date.now() / 1000);
    const iat = now - 5_000;
    const exp = now + 3_000; // half of 8000s TTL elapsed
    const cookies: Array<{ name: string; value: string; opts: Record<string, unknown> }> = [];
    const auth = {
      authenticate: async () => principal,
      renewSession: async () => ({
        accessToken: "renewed-jwt",
        tokenType: "Bearer" as const,
        expiresIn: 28_800,
        tenant: {} as never,
        user: {} as never,
      }),
    };
    const jwt = { decode: () => ({ iat, exp }) };
    const guard = new AuthGuard(auth as never, jwt as never);
    const ctx = {
      switchToHttp: () => ({
        getRequest: () => ({
          method: "GET",
          headers: { authorization: "Bearer old-jwt", cookie: `${CSRF_COOKIE}=csrf-keep` },
          user: undefined,
        }),
        getResponse: () => ({
          cookie: (name: string, value: string, opts: Record<string, unknown>) => {
            cookies.push({ name, value, opts });
          },
        }),
      }),
    } as never;

    await expect(guard.canActivate(ctx)).resolves.toBe(true);
    const session = cookies.find((c) => c.name === SESSION_COOKIE);
    expect(session?.value).toBe("renewed-jwt");
    expect(session?.opts.maxAge).toBeGreaterThanOrEqual(28_800 * 1000);
    expect(cookies.find((c) => c.name === CSRF_COOKIE)?.value).toBe("csrf-keep");
  });

  it("does not renew when less than half the TTL has elapsed", async () => {
    const now = Math.floor(Date.now() / 1000);
    let renewed = false;
    const auth = {
      authenticate: async () => principal,
      renewSession: async () => {
        renewed = true;
        return {
          accessToken: "renewed-jwt",
          tokenType: "Bearer" as const,
          expiresIn: 28_800,
          tenant: {} as never,
          user: {} as never,
        };
      },
    };
    const jwt = { decode: () => ({ iat: now - 100, exp: now + 28_700 }) };
    const guard = new AuthGuard(auth as never, jwt as never);
    const cookies: unknown[] = [];
    await expect(
      guard.canActivate({
        switchToHttp: () => ({
          getRequest: () => ({
            method: "GET",
            headers: { authorization: "Bearer young-jwt" },
          }),
          getResponse: () => ({
            cookie: (...args: unknown[]) => {
              cookies.push(args);
            },
          }),
        }),
      } as never),
    ).resolves.toBe(true);
    expect(renewed).toBe(false);
    expect(cookies).toHaveLength(0);
  });
});
