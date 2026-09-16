import type { SsoConfig } from "@omnivigil/core";
import { AppError } from "@omnivigil/core";

export function assertSsoConfig(config: SsoConfig): void {
  if (config.provider === "none") return;
  if (config.provider === "oidc") {
    if (!config.oidcIssuer || !config.oidcClientId) {
      throw new AppError("validation_error", "OIDC requires issuer and client id");
    }
    return;
  }
  if (!config.samlEntityId || !config.samlMetadataUrl) {
    throw new AppError("validation_error", "SAML requires entity id and metadata URL");
  }
}

/** Structural OIDC JWT parse. Live JWKS verification belongs to the IdP integration worker. */
export function readJwtPayload(idToken: string): Record<string, unknown> {
  const parts = idToken.split(".");
  if (parts.length !== 3) throw new AppError("unauthorized", "invalid id token");
  try {
    const json = Buffer.from(parts[1]!, "base64url").toString("utf8");
    return JSON.parse(json) as Record<string, unknown>;
  } catch {
    throw new AppError("unauthorized", "invalid id token payload");
  }
}

export function validateOidcClaims(payload: Record<string, unknown>, config: SsoConfig): void {
  if (config.provider !== "oidc") throw new AppError("forbidden", "OIDC is not enabled for this tenant");
  if (typeof payload.iss !== "string" || payload.iss !== config.oidcIssuer) {
    throw new AppError("unauthorized", "oidc issuer mismatch");
  }
  const aud = payload.aud;
  const audience = config.oidcAudience ?? config.oidcClientId;
  const audOk = aud === audience || (Array.isArray(aud) && aud.includes(audience));
  if (audience && !audOk) throw new AppError("unauthorized", "oidc audience mismatch");
  if (typeof payload.exp === "number" && payload.exp * 1000 < Date.now()) {
    throw new AppError("unauthorized", "oidc token expired");
  }
}
