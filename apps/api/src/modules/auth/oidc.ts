import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { AppError } from "@omnivigil/core";
import type { Response } from "express";

export const OIDC_STATE_COOKIE = "omnivigil_oidc";
export const OIDC_COOKIE_TTL_SEC = 600;
export const OIDC_ALLOWED_ALGS = ["RS256", "ES256"] as const;

export interface OidcSettings {
  issuer: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  audience: string;
}

export interface OidcDiscovery {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
}

export interface OidcJwk {
  kty?: string;
  kid?: string;
  alg?: string;
  use?: string;
  crv?: string;
  n?: string;
  e?: string;
  x?: string;
  y?: string;
}

export interface OidcJwks {
  keys: OidcJwk[];
}

export interface OidcPkceCookie {
  state: string;
  verifier: string;
  nonce: string;
  exp: number;
}

export function oidcConfigured(issuer: string | undefined | null): boolean {
  return typeof issuer === "string" && issuer.trim().length > 0;
}

export function requireOidcSettings(input: {
  issuer?: string | null;
  clientId?: string | null;
  clientSecret?: string | null;
  redirectUri?: string | null;
  audience?: string | null;
}): OidcSettings {
  if (!oidcConfigured(input.issuer)) {
    throw new AppError("not_found", "oidc is not configured");
  }
  const issuer = input.issuer!.trim().replace(/\/+$/, "");
  const clientId = input.clientId?.trim() ?? "";
  const clientSecret = input.clientSecret?.trim() ?? "";
  const redirectUri = input.redirectUri?.trim() ?? "";
  if (!clientId || !clientSecret || !redirectUri) {
    throw new AppError("validation_error", "oidc client is incomplete");
  }
  return {
    issuer,
    clientId,
    clientSecret,
    redirectUri,
    audience: input.audience?.trim() || clientId,
  };
}

export function createPkce(): { verifier: string; challenge: string; state: string; nonce: string } {
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  return {
    verifier,
    challenge,
    state: randomBytes(16).toString("base64url"),
    nonce: randomBytes(16).toString("base64url"),
  };
}

export function buildAuthorizationUrl(
  authorizationEndpoint: string,
  settings: OidcSettings,
  pkce: { challenge: string; state: string; nonce: string },
): string {
  const url = new URL(authorizationEndpoint);
  url.searchParams.set("client_id", settings.clientId);
  url.searchParams.set("redirect_uri", settings.redirectUri);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", "openid email profile");
  url.searchParams.set("state", pkce.state);
  url.searchParams.set("nonce", pkce.nonce);
  url.searchParams.set("code_challenge", pkce.challenge);
  url.searchParams.set("code_challenge_method", "S256");
  if (settings.audience && settings.audience !== settings.clientId) {
    url.searchParams.set("audience", settings.audience);
  }
  return url.toString();
}

export function signOidcCookie(payload: OidcPkceCookie, secret: string): string {
  const body = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const mac = createHmac("sha256", secret).update(body).digest("base64url");
  return `${body}.${mac}`;
}

export function readOidcCookie(value: string | undefined, secret: string): OidcPkceCookie {
  if (!value) throw new AppError("unauthorized", "oidc state mismatch");
  const dot = value.indexOf(".");
  if (dot <= 0) throw new AppError("unauthorized", "oidc state mismatch");
  const body = value.slice(0, dot);
  const mac = value.slice(dot + 1);
  const expected = createHmac("sha256", secret).update(body).digest("base64url");
  const a = Buffer.from(mac);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    throw new AppError("unauthorized", "oidc state mismatch");
  }
  try {
    const parsed = JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as OidcPkceCookie;
    if (!parsed.state || !parsed.verifier || !parsed.nonce) {
      throw new AppError("unauthorized", "oidc state mismatch");
    }
    if (typeof parsed.exp !== "number" || parsed.exp * 1000 < Date.now()) {
      throw new AppError("unauthorized", "oidc state mismatch");
    }
    return parsed;
  } catch (error) {
    if (error instanceof AppError) throw error;
    throw new AppError("unauthorized", "oidc state mismatch");
  }
}

export function attachOidcStateCookie(res: Response, value: string): void {
  const secure = process.env.NODE_ENV === "production";
  res.cookie(OIDC_STATE_COOKIE, value, {
    httpOnly: true,
    secure,
    sameSite: "lax",
    path: "/",
    maxAge: OIDC_COOKIE_TTL_SEC * 1000,
  });
}

export function clearOidcStateCookie(res: Response): void {
  const secure = process.env.NODE_ENV === "production";
  res.clearCookie(OIDC_STATE_COOKIE, {
    httpOnly: true,
    secure,
    sameSite: "lax",
    path: "/",
  });
}

export function assertRedirectUriExact(configured: string, candidate?: string | null): void {
  if (candidate && candidate !== configured) {
    throw new AppError("unauthorized", "oidc redirect_uri mismatch");
  }
}

function decodeJwtPart(part: string): unknown {
  return JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
}

export function readUnverifiedJwtHeader(idToken: string): { alg?: string; kid?: string } {
  const parts = idToken.split(".");
  if (parts.length !== 3) throw new AppError("unauthorized", "invalid id token");
  const header = decodeJwtPart(parts[0]!) as { alg?: string; kid?: string };
  return header;
}

function audienceMatches(aud: unknown, expected: string): boolean {
  if (aud === expected) return true;
  return Array.isArray(aud) && aud.includes(expected);
}

function issuerMatches(iss: unknown, expected: string): boolean {
  if (typeof iss !== "string") return false;
  return iss.replace(/\/+$/, "") === expected.replace(/\/+$/, "");
}

export async function verifyOidcIdToken(
  idToken: string,
  opts: { issuer: string; audience: string; nonce: string; jwks: OidcJwks },
): Promise<Record<string, unknown>> {
  const parts = idToken.split(".");
  if (parts.length !== 3) throw new AppError("unauthorized", "invalid id token");
  const header = decodeJwtPart(parts[0]!) as { alg?: unknown; kid?: unknown };
  const alg = typeof header.alg === "string" ? header.alg : "";
  if (!alg || alg.toLowerCase() === "none") {
    throw new AppError("unauthorized", "oidc id_token alg rejected");
  }
  if (alg === "HS256" || alg.startsWith("HS")) {
    throw new AppError("unauthorized", "oidc id_token alg rejected");
  }
  if (!(OIDC_ALLOWED_ALGS as readonly string[]).includes(alg)) {
    throw new AppError("unauthorized", "oidc id_token alg rejected");
  }
  const kid = typeof header.kid === "string" ? header.kid : undefined;
  const jwk = selectJwk(opts.jwks.keys, kid, alg);
  if (!jwk) throw new AppError("unauthorized", "oidc jwks key not found");
  const data = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
  const signature = new Uint8Array(Buffer.from(parts[2]!, "base64url"));
  const ok = await verifyJwsSignature(alg, jwk, data, signature);
  if (!ok) throw new AppError("unauthorized", "oidc id_token signature invalid");
  const payload = decodeJwtPart(parts[1]!) as Record<string, unknown>;
  if (!issuerMatches(payload.iss, opts.issuer)) {
    throw new AppError("unauthorized", "oidc issuer mismatch");
  }
  if (!audienceMatches(payload.aud, opts.audience)) {
    throw new AppError("unauthorized", "oidc audience mismatch");
  }
  if (typeof payload.exp !== "number" || payload.exp + 60 < Date.now() / 1000) {
    throw new AppError("unauthorized", "oidc token expired");
  }
  if (payload.nonce !== opts.nonce) {
    throw new AppError("unauthorized", "oidc nonce mismatch");
  }
  return payload;
}

export function verifiedEmailFromIdToken(payload: Record<string, unknown>): string {
  const verified = payload.email_verified === true || payload.email_verified === "true";
  if (!verified) throw new AppError("unauthorized", "oidc email is not verified");
  const email = payload.email;
  if (typeof email !== "string" || !email.includes("@")) {
    throw new AppError("unauthorized", "oidc token is missing an email claim");
  }
  return email.toLowerCase();
}

function selectJwk(keys: OidcJwk[], kid: string | undefined, alg: string): OidcJwk | undefined {
  const usable = keys.filter((key) => {
    if (key.use && key.use !== "sig") return false;
    if (key.alg && key.alg !== alg) return false;
    if (alg === "RS256" && key.kty !== "RSA") return false;
    if (alg === "ES256" && key.kty !== "EC") return false;
    return true;
  });
  if (kid) return usable.find((key) => key.kid === kid);
  return usable.length === 1 ? usable[0] : undefined;
}

async function verifyJwsSignature(alg: string, jwk: OidcJwk, data: Uint8Array, signature: Uint8Array): Promise<boolean> {
  const sig = signature as BufferSource;
  const msg = data as BufferSource;
  try {
    if (alg === "RS256") {
      if (!jwk.n || !jwk.e) return false;
      const key = await crypto.subtle.importKey(
        "jwk",
        { kty: "RSA", n: jwk.n, e: jwk.e, alg: "RS256", ext: true },
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["verify"],
      );
      return crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, sig, msg);
    }
    if (alg === "ES256") {
      if (!jwk.x || !jwk.y) return false;
      const key = await crypto.subtle.importKey(
        "jwk",
        { kty: "EC", crv: jwk.crv ?? "P-256", x: jwk.x, y: jwk.y, alg: "ES256", ext: true },
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"],
      );
      return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sig, msg);
    }
    return false;
  } catch {
    return false;
  }
}
