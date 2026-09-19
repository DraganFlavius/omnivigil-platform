import { describe, expect, it } from "vitest";
import { parseAccessTokenPayload, principalMatchesToken } from "./access-token";

const valid = {
  sub: "11111111-1111-4111-8111-111111111111",
  tid: "22222222-2222-4222-8222-222222222222",
  jti: "33333333-3333-4333-8333-333333333333",
  role: "admin" as const,
  email: "owner@example.com",
  name: "Ada",
  iss: "omnivigil",
  aud: "omnivigil-api",
};

describe("parseAccessTokenPayload", () => {
  it("accepts a tenant-scoped role claim", () => {
    expect(parseAccessTokenPayload(valid).tid).toBe(valid.tid);
    expect(parseAccessTokenPayload(valid).role).toBe("admin");
  });

  it("rejects unknown roles and unsigned-looking payloads", () => {
    expect(() => parseAccessTokenPayload({ ...valid, role: "superuser" })).toThrow();
    expect(() => parseAccessTokenPayload({ ...valid, sub: "not-a-uuid" })).toThrow();
    expect(() => parseAccessTokenPayload({ ...valid, tid: "not-a-uuid" })).toThrow();
  });

  it("accepts tenant_id as an OIDC/SAML-aligned alias for tid", () => {
    const { tid, ...rest } = valid;
    const parsed = parseAccessTokenPayload({ ...rest, tenant_id: tid });
    expect(parsed.tid).toBe(tid);
    expect(parsed.tenant_id).toBe(tid);
  });

  it("rejects mismatched tid and tenant_id", () => {
    expect(() =>
      parseAccessTokenPayload({
        ...valid,
        tenant_id: "33333333-3333-4333-8333-333333333333",
      }),
    ).toThrow();
  });

  it("requires jti for session tokens", () => {
    const { jti: _removed, ...without } = valid;
    expect(() => parseAccessTokenPayload(without)).toThrow();
    expect(parseAccessTokenPayload(valid).jti).toBe(valid.jti);
  });
});

describe("principalMatchesToken", () => {
  it("fails closed when JWT tenant or role drifts from the directory", () => {
    const principal = { userId: valid.sub, tenantId: valid.tid, role: "admin" as const };
    expect(principalMatchesToken(valid, principal)).toBe(true);
    expect(principalMatchesToken(valid, { ...principal, role: "viewer" })).toBe(false);
    expect(
      principalMatchesToken(valid, {
        ...principal,
        tenantId: "33333333-3333-4333-8333-333333333333",
      }),
    ).toBe(false);
  });
});
