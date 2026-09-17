import { describe, expect, it } from "vitest";
import {
  CSRF_COOKIE,
  CSRF_HEADER,
  SESSION_COOKIE,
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
});
