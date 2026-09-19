import { createSign, generateKeyPairSync, randomBytes, type KeyObject } from "node:crypto";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { JwtService } from "@nestjs/jwt";
import { AppError, isAppError } from "@omnivigil/core";
import express from "express";
import { SESSION_COOKIE } from "../../common/session-cookies";
import { assertProductionIdentity } from "../../config/production-guard";
import { AuthController } from "./auth.controller";
import { AuthService } from "./auth.service";
import type { OidcAdapter } from "./oidc-adapter";
import { OIDC_STATE_COOKIE, verifyOidcIdToken } from "./oidc";
import { OidcService } from "./oidc.service";

const issuer = "https://tenant.okta.com";
const clientId = "ov-web";
const redirectUri = "https://app.example/v1/auth/oidc/callback";
const jwtSecret = "oidc-test-jwt-secret-must-be-32b-ok";
const pepper = "oidc-test-pepper-must-be-32bytesok";
const tenantId = "11111111-1111-4111-8111-111111111111";
const userId = "22222222-2222-4222-8222-222222222222";
const existingEmail = "alice@example.com";

const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const publicJwk = { ...publicKey.export({ format: "jwk" }), kid: "test-rsa", alg: "RS256", use: "sig", kty: "RSA" as const };

const now = new Date("2026-09-17T12:00:00.000Z");
const existingUser = {
  id: userId,
  tenantId,
  email: existingEmail,
  name: "Alice",
  role: "owner" as const,
  passwordHash: "scrypt-hash",
  createdAt: now,
  updatedAt: now,
  createdBy: null,
  updatedBy: null,
  deletedAt: null,
};
const existingTenant = {
  id: tenantId,
  name: "Acme",
  slug: "acme",
  status: "active" as const,
  retentionDays: 365,
  ssoConfig: null,
  createdAt: now,
  updatedAt: now,
  createdBy: userId,
  updatedBy: userId,
  deletedAt: null,
};
const existingMembership = {
  id: "33333333-3333-4333-8333-333333333333",
  userId,
  tenantId,
  role: "owner" as const,
  createdAt: now,
};

function signRs256(key: KeyObject, payload: Record<string, unknown>, alg = "RS256"): string {
  const header = { alg, typ: "JWT", kid: "test-rsa" };
  const h = Buffer.from(JSON.stringify(header)).toString("base64url");
  const p = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const data = `${h}.${p}`;
  const sig = createSign("RSA-SHA256").update(data).sign(key).toString("base64url");
  return `${data}.${sig}`;
}

function configStub(oidcOn: boolean) {
  const values: Record<string, unknown> = {
    NODE_ENV: "test",
    OMNIVIGIL_JWT_SECRET: jwtSecret,
    OMNIVIGIL_JWT_ISSUER: "omnivigil",
    OMNIVIGIL_JWT_AUDIENCE: "omnivigil-api",
    OMNIVIGIL_SESSION_TTL_SEC: 900,
    OMNIVIGIL_API_KEY_PEPPER: pepper,
    OMNIVIGIL_OIDC_ISSUER: oidcOn ? issuer : "",
    OMNIVIGIL_OIDC_CLIENT_ID: oidcOn ? clientId : "",
    OMNIVIGIL_OIDC_CLIENT_SECRET: oidcOn ? "confidential-client-secret" : "",
    OMNIVIGIL_OIDC_REDIRECT_URI: oidcOn ? redirectUri : "",
    OMNIVIGIL_OIDC_AUDIENCE: "",
  };
  return { get: (key: string) => values[key] };
}

function mockPrisma(user: typeof existingUser | null) {
  let userCreates = 0;
  return {
    userCreates: () => userCreates,
    withIdentityLookup: async (fn: (tx: unknown) => unknown) =>
      fn({
        user: {
          findFirst: async ({ where }: { where: { email?: string } }) => {
            if (!user) return null;
            if (where.email && where.email !== user.email) return null;
            return user;
          },
        },
      }),
    tenant: {
      findFirst: async () => (user ? existingTenant : null),
    },
    withTenant: async (_tid: string, fn: (tx: unknown) => unknown) =>
      fn({
        tenantMembership: {
          findUnique: async () => (user ? existingMembership : null),
        },
        auditEvent: { create: async () => ({}) },
        user: {
          create: async () => {
            userCreates += 1;
            throw new Error("JIT user create is off");
          },
        },
      }),
  };
}

function mockAdapter(box: { idToken: string; exchanges: number }): OidcAdapter {
  return {
    discover: async () => ({
      issuer,
      authorization_endpoint: `${issuer}/oauth2/v1/authorize`,
      token_endpoint: `${issuer}/oauth2/v1/token`,
      jwks_uri: `${issuer}/oauth2/v1/keys`,
    }),
    jwks: async () => ({ keys: [publicJwk] }),
    exchangeCode: async () => {
      box.exchanges += 1;
      return { id_token: box.idToken };
    },
  };
}

function writeAppError(res: express.Response, error: unknown): void {
  if (isAppError(error)) {
    if (!res.headersSent) {
      res.status(error.httpStatus).json({ error: { code: error.code, message: error.message } });
    }
    return;
  }
  throw error;
}

const servers: Array<{ close: () => Promise<void> }> = [];

async function boot(opts: { oidcOn: boolean; user: typeof existingUser | null; adapter: OidcAdapter }) {
  const prisma = mockPrisma(opts.user);
  const config = configStub(opts.oidcOn);
  const jwt = new JwtService({
    secret: jwtSecret,
    signOptions: { algorithm: "HS256", issuer: "omnivigil", audience: "omnivigil-api", expiresIn: 900 },
  });
  const auth = new AuthService(prisma as never, jwt, config as never);
  const oidc = new OidcService(auth, config as never, opts.adapter);
  const controller = new AuthController(auth, oidc);
  const app = express();
  app.get("/v1/auth/oidc/start", (req, res) => {
    void controller.oidcStart(req, res).catch((error) => writeAppError(res, error));
  });
  app.get("/v1/auth/oidc/callback", (req, res) => {
    void controller
      .oidcCallback(req, res)
      .then((body) => {
        if (!res.headersSent) res.status(200).json(body);
      })
      .catch((error) => writeAppError(res, error));
  });
  const server = await new Promise<import("node:http").Server>((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  servers.push({
    close: () =>
      new Promise((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  });
  const addr = server.address() as AddressInfo;
  return { prisma, base: `http://127.0.0.1:${addr.port}` };
}

function setCookies(res: Response): string[] {
  const anyHeaders = res.headers as unknown as { getSetCookie?: () => string[] };
  if (typeof anyHeaders.getSetCookie === "function") return anyHeaders.getSetCookie();
  const single = res.headers.get("set-cookie");
  return single ? [single] : [];
}

function cookieHeader(rows: string[]): string {
  return rows
    .map((row) => row.split(";")[0]!.trim())
    .filter(Boolean)
    .join("; ");
}

afterEach(async () => {
  while (servers.length) {
    const server = servers.pop();
    if (server) await server.close();
  }
});

describe("OIDC authorization-code + PKCE", () => {
  it("OIDC unset → GET /v1/auth/oidc/start returns 404", async () => {
    const { base } = await boot({
      oidcOn: false,
      user: existingUser,
      adapter: mockAdapter({ idToken: "", exchanges: 0 }),
    });
    const res = await fetch(`${base}/v1/auth/oidc/start`, { redirect: "manual" });
    expect(res.status).toBe(404);
    const body = (await res.json()) as { error: { code: string } };
    expect(body.error.code).toBe("not_found");
  });

  it("start sets state cookie and Location contains client_id + code_challenge", async () => {
    const { base } = await boot({
      oidcOn: true,
      user: existingUser,
      adapter: mockAdapter({ idToken: "", exchanges: 0 }),
    });
    const res = await fetch(`${base}/v1/auth/oidc/start`, { redirect: "manual" });
    expect(res.status).toBe(302);
    const location = res.headers.get("location") ?? "";
    const url = new URL(location);
    expect(`${url.origin}${url.pathname}`).toBe(`${issuer}/oauth2/v1/authorize`);
    expect(url.searchParams.get("client_id")).toBe(clientId);
    expect(url.searchParams.get("code_challenge")).toBeTruthy();
    expect(url.searchParams.get("code_challenge_method")).toBe("S256");
    expect(url.searchParams.get("redirect_uri")).toBe(redirectUri);
    const cookies = setCookies(res);
    const oidc = cookies.find((row) => row.startsWith(`${OIDC_STATE_COOKIE}=`));
    expect(oidc).toBeTruthy();
    expect(oidc).toMatch(/httponly/i);
    expect(oidc).toMatch(/samesite=lax/i);
  });

  it("callback with bad state → 401", async () => {
    const box = { idToken: "should-not-exchange", exchanges: 0 };
    const { base } = await boot({ oidcOn: true, user: existingUser, adapter: mockAdapter(box) });
    const start = await fetch(`${base}/v1/auth/oidc/start`, { redirect: "manual" });
    const res = await fetch(`${base}/v1/auth/oidc/callback?code=abc&state=not-the-state`, {
      redirect: "manual",
      headers: { cookie: cookieHeader(setCookies(start)) },
    });
    expect(res.status).toBe(401);
    expect(box.exchanges).toBe(0);
    const body = (await res.json()) as { error: { code: string } };
    expect(body.error.code).toBe("unauthorized");
    expect(setCookies(res).some((row) => row.startsWith(`${SESSION_COOKIE}=`))).toBe(false);
  });

  it("callback with valid mocked id_token + existing user email → session cookie Set-Cookie HttpOnly", async () => {
    const box = { idToken: "", exchanges: 0 };
    const { base } = await boot({ oidcOn: true, user: existingUser, adapter: mockAdapter(box) });
    const start = await fetch(`${base}/v1/auth/oidc/start`, { redirect: "manual" });
    const location = new URL(start.headers.get("location") ?? "");
    box.idToken = signRs256(privateKey, {
      iss: issuer,
      aud: clientId,
      exp: Math.floor(Date.now() / 1000) + 300,
      nonce: location.searchParams.get("nonce"),
      email: existingEmail,
      email_verified: true,
    });
    const res = await fetch(
      `${base}/v1/auth/oidc/callback?code=ok&state=${encodeURIComponent(location.searchParams.get("state") ?? "")}`,
      { redirect: "manual", headers: { cookie: cookieHeader(setCookies(start)) } },
    );
    expect(res.status).toBe(200);
    const session = setCookies(res).find((row) => row.startsWith(`${SESSION_COOKIE}=`));
    expect(session).toBeTruthy();
    expect(session).toMatch(/httponly/i);
    const body = (await res.json()) as { user: { email: string }; accessToken: string };
    expect(body.user.email).toBe(existingEmail);
    expect(body.accessToken.length).toBeGreaterThan(20);
  });

  it("callback with unknown email → 403, no session", async () => {
    const box = { idToken: "", exchanges: 0 };
    const { base, prisma } = await boot({ oidcOn: true, user: null, adapter: mockAdapter(box) });
    const start = await fetch(`${base}/v1/auth/oidc/start`, { redirect: "manual" });
    const location = new URL(start.headers.get("location") ?? "");
    box.idToken = signRs256(privateKey, {
      iss: issuer,
      aud: clientId,
      exp: Math.floor(Date.now() / 1000) + 300,
      nonce: location.searchParams.get("nonce"),
      email: "nobody@example.com",
      email_verified: true,
    });
    const res = await fetch(
      `${base}/v1/auth/oidc/callback?code=ok&state=${encodeURIComponent(location.searchParams.get("state") ?? "")}`,
      { redirect: "manual", headers: { cookie: cookieHeader(setCookies(start)) } },
    );
    expect(res.status).toBe(403);
    const body = (await res.json()) as { error: { code: string; message: string } };
    expect(body.error.code).toBe("forbidden");
    expect(body.error.message).toBe("oidc_user_not_provisioned");
    expect(setCookies(res).some((row) => row.startsWith(`${SESSION_COOKIE}=`))).toBe(false);
    expect(prisma.userCreates()).toBe(0);
  });
});

describe("OIDC token validation (no network)", () => {
  it("rejects alg=none and HS256 id_tokens", async () => {
    const payload = {
      iss: issuer,
      aud: clientId,
      exp: Math.floor(Date.now() / 1000) + 300,
      nonce: "n",
      email: existingEmail,
      email_verified: true,
    };
    const none = `${Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url")}.${Buffer.from(JSON.stringify(payload)).toString("base64url")}.`;
    await expect(
      verifyOidcIdToken(none, { issuer, audience: clientId, nonce: "n", jwks: { keys: [publicJwk] } }),
    ).rejects.toBeInstanceOf(AppError);
    const hs = signRs256(privateKey, payload, "HS256");
    await expect(
      verifyOidcIdToken(hs, { issuer, audience: clientId, nonce: "n", jwks: { keys: [publicJwk] } }),
    ).rejects.toBeInstanceOf(AppError);
  });
});

describe("Prompt 18 production guard", () => {
  it("still throws on production user=postgres", () => {
    expect(() =>
      assertProductionIdentity({
        nodeEnv: "production",
        databaseUrl: "postgresql://postgres:postgres@localhost:5432/omnivigil",
        jwtSecret: randomBytes(32).toString("hex"),
        apiKeyPepper: randomBytes(32).toString("hex"),
      }),
    ).toThrow(AppError);
  });
});
