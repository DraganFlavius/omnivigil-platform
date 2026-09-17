import { AppError } from "@omnivigil/core";
import type { OidcDiscovery, OidcJwks } from "./oidc";

export const OIDC_ADAPTER = "OIDC_ADAPTER";

export interface OidcTokenResponse {
  id_token?: string;
  error?: string;
}

export interface OidcAdapter {
  discover(issuer: string): Promise<OidcDiscovery>;
  jwks(jwksUri: string): Promise<OidcJwks>;
  exchangeCode(tokenEndpoint: string, body: URLSearchParams): Promise<OidcTokenResponse>;
}

const CACHE_MS = 5 * 60 * 1000;
const discoveryCache = new Map<string, { exp: number; doc: OidcDiscovery }>();
const jwksCache = new Map<string, { exp: number; keys: OidcJwks }>();

async function getJson(url: string): Promise<unknown> {
  const response = await fetch(url, {
    method: "GET",
    redirect: "error",
    headers: { accept: "application/json" },
    signal: AbortSignal.timeout(5_000),
  });
  if (!response.ok) {
    throw new AppError("unauthorized", "oidc discovery failed");
  }
  return response.json();
}

function asDiscovery(issuer: string, raw: unknown): OidcDiscovery {
  const doc = raw as Record<string, unknown>;
  const authorization_endpoint = doc.authorization_endpoint;
  const token_endpoint = doc.token_endpoint;
  const jwks_uri = doc.jwks_uri;
  const iss = typeof doc.issuer === "string" ? doc.issuer : issuer;
  if (
    typeof authorization_endpoint !== "string" ||
    typeof token_endpoint !== "string" ||
    typeof jwks_uri !== "string"
  ) {
    throw new AppError("unauthorized", "oidc discovery failed");
  }
  return { issuer: iss, authorization_endpoint, token_endpoint, jwks_uri };
}

export function createLiveOidcAdapter(): OidcAdapter {
  return {
    async discover(issuer: string): Promise<OidcDiscovery> {
      const key = issuer.replace(/\/+$/, "");
      const hit = discoveryCache.get(key);
      if (hit && hit.exp > Date.now()) return hit.doc;
      const url = `${key}/.well-known/openid-configuration`;
      const doc = asDiscovery(key, await getJson(url));
      discoveryCache.set(key, { exp: Date.now() + CACHE_MS, doc });
      return doc;
    },
    async jwks(jwksUri: string): Promise<OidcJwks> {
      const hit = jwksCache.get(jwksUri);
      if (hit && hit.exp > Date.now()) return hit.keys;
      const raw = (await getJson(jwksUri)) as OidcJwks;
      if (!raw || !Array.isArray(raw.keys)) {
        throw new AppError("unauthorized", "oidc jwks unavailable");
      }
      const keys = { keys: raw.keys };
      jwksCache.set(jwksUri, { exp: Date.now() + CACHE_MS, keys });
      return keys;
    },
    async exchangeCode(tokenEndpoint: string, body: URLSearchParams): Promise<OidcTokenResponse> {
      const response = await fetch(tokenEndpoint, {
        method: "POST",
        redirect: "error",
        headers: {
          accept: "application/json",
          "content-type": "application/x-www-form-urlencoded",
        },
        body: body.toString(),
        signal: AbortSignal.timeout(5_000),
      });
      if (!response.ok) {
        throw new AppError("unauthorized", "oidc token exchange failed");
      }
      return (await response.json()) as OidcTokenResponse;
    },
  };
}
