import { describe, expect, it } from "vitest";
import {
  CSRF_COOKIE,
  CSRF_HEADER,
  SESSION_COOKIE,
  attachSessionCookies,
  csrfMatches,
  csrfRequired,
  parseCookieHeader,
} from "./session-cookies";

describe("session cookies", () => {
  it("parses the session cookie from the Cookie header", () => {
    expect(parseCookieHeader(`${SESSION_COOKIE}=abc; ${CSRF_COOKIE}=def`, SESSION_COOKIE)).toBe("abc");
    expect(parseCookieHeader(`${SESSION_COOKIE}=abc; ${CSRF_COOKIE}=def`, CSRF_COOKIE)).toBe("def");
  });

  it("requires double-submit CSRF only for cookie-authenticated mutations", () => {
    expect(csrfRequired("POST", false, true)).toBe(true);
    expect(csrfRequired("GET", false, true)).toBe(false);
    expect(csrfRequired("POST", true, true)).toBe(false);
    expect(csrfRequired("POST", false, false)).toBe(false);
    expect(CSRF_HEADER).toBe("x-omnivigil-csrf");
  });

  it("compares CSRF header to cookie in constant time", () => {
    expect(csrfMatches("aaaa", "aaaa")).toBe(true);
    expect(csrfMatches("aaaa", "bbbb")).toBe(false);
    expect(csrfMatches(undefined, "aaaa")).toBe(false);
  });

  it("sets HttpOnly session cookie, SameSite=Lax, Secure only in production", () => {
    const previous = process.env.NODE_ENV;
    const calls: Array<{ name: string; value: string; opts: Record<string, unknown> }> = [];
    const res = {
      cookie: (name: string, value: string, opts: Record<string, unknown>) => {
        calls.push({ name, value, opts });
      },
    };
    try {
      process.env.NODE_ENV = "test";
      attachSessionCookies(res as never, "jwt-token", 28_800, "csrf-token");
      const session = calls.find((c) => c.name === SESSION_COOKIE);
      expect(session?.opts.httpOnly).toBe(true);
      expect(session?.opts.secure).toBe(false);
      expect(session?.opts.sameSite).toBe("lax");
      expect(session?.opts.maxAge).toBeGreaterThanOrEqual(28_800 * 1000);
      const csrf = calls.find((c) => c.name === CSRF_COOKIE);
      expect(csrf?.opts.httpOnly).toBe(false);
      expect(csrf?.opts.sameSite).toBe("lax");

      calls.length = 0;
      process.env.NODE_ENV = "production";
      attachSessionCookies(res as never, "jwt-token", 28_800, "csrf-token");
      expect(calls.find((c) => c.name === SESSION_COOKIE)?.opts.secure).toBe(true);
      expect(calls.find((c) => c.name === CSRF_COOKIE)?.opts.secure).toBe(true);
      expect(calls.find((c) => c.name === SESSION_COOKIE)?.opts.maxAge).toBeGreaterThanOrEqual(
        8 * 60 * 60 * 1000,
      );
    } finally {
      process.env.NODE_ENV = previous;
    }
  });
});
