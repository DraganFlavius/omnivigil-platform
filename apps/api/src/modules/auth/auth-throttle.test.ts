import { describe, expect, it } from "vitest";
import { AppError } from "@omnivigil/core";
import {
  AUTH_THROTTLE_LIMIT,
  assertInviteAcceptThrottles,
  assertLoginThrottles,
  createMemoryAuthThrottleStore,
  inviteTokenKey,
  loginEmailKey,
  loginIpKey,
} from "./auth-throttle";

describe("auth throttle", () => {
  it("11th login from same IP in window → auth_rate_limited", async () => {
    const store = createMemoryAuthThrottleStore();
    for (let i = 0; i < AUTH_THROTTLE_LIMIT; i++) {
      await assertLoginThrottles(store, { ip: "1.2.3.4", email: `u${i}@example.com` });
    }
    await expect(
      assertLoginThrottles(store, { ip: "1.2.3.4", email: "other@example.com" }),
    ).rejects.toMatchObject({
      code: "auth_rate_limited",
      details: expect.objectContaining({ retryAfterSec: expect.any(Number) }),
    });
    expect(store.buckets.has(loginIpKey("1.2.3.4"))).toBe(true);
  });

  it("different IP still allowed when one IP is exhausted", async () => {
    const store = createMemoryAuthThrottleStore();
    for (let i = 0; i < AUTH_THROTTLE_LIMIT; i++) {
      await assertLoginThrottles(store, { ip: "1.2.3.4", email: `a${i}@example.com` });
    }
    await expect(
      assertLoginThrottles(store, { ip: "1.2.3.4", email: "blocked@example.com" }),
    ).rejects.toBeInstanceOf(AppError);

    await expect(
      assertLoginThrottles(store, { ip: "9.9.9.9", email: "ok@example.com" }),
    ).resolves.toBeUndefined();
  });

  it("11th invite accept for same token prefix → auth_rate_limited", async () => {
    const store = createMemoryAuthThrottleStore();
    const token = "invite-token-abcdefghijklmnop";
    for (let i = 0; i < AUTH_THROTTLE_LIMIT; i++) {
      await assertInviteAcceptThrottles(store, { ip: `10.0.0.${i}`, token });
    }
    await expect(
      assertInviteAcceptThrottles(store, { ip: "10.0.0.99", token }),
    ).rejects.toMatchObject({ code: "auth_rate_limited" });
    expect(store.buckets.has(inviteTokenKey(token))).toBe(true);
  });

  it("email bucket is independent of IP", async () => {
    const store = createMemoryAuthThrottleStore();
    const email = "same@example.com";
    for (let i = 0; i < AUTH_THROTTLE_LIMIT; i++) {
      await assertLoginThrottles(store, { ip: `8.8.8.${i}`, email });
    }
    await expect(assertLoginThrottles(store, { ip: "1.1.1.1", email })).rejects.toMatchObject({
      code: "auth_rate_limited",
    });
    expect(store.buckets.has(loginEmailKey(email))).toBe(true);
  });
});
