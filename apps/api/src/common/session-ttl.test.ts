import { describe, expect, it } from "vitest";
import {
  SESSION_TTL_DEFAULT_SEC,
  SESSION_TTL_MAX_SEC,
  clampSessionTtlSec,
  sessionNeedsRenewal,
} from "./session-ttl";

describe("session TTL", () => {
  it("defaults to 8 hours and caps at 24 hours", () => {
    expect(SESSION_TTL_DEFAULT_SEC).toBe(28_800);
    expect(SESSION_TTL_MAX_SEC).toBe(86_400);
    expect(clampSessionTtlSec(28_800)).toBe(28_800);
    expect(clampSessionTtlSec(100_000)).toBe(86_400);
  });

  it("renews only after half the absolute TTL has elapsed", () => {
    const iat = 1_000_000;
    const exp = iat + 28_800;
    expect(sessionNeedsRenewal(iat, exp, iat + 14_399)).toBe(false);
    expect(sessionNeedsRenewal(iat, exp, iat + 14_400)).toBe(true);
    expect(sessionNeedsRenewal(iat, exp, iat + 20_000)).toBe(true);
    expect(sessionNeedsRenewal(undefined, exp, iat + 20_000)).toBe(false);
  });
});
