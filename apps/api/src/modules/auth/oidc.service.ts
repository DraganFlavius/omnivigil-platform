import { Inject, Injectable } from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import { AppError } from "@omnivigil/core";
import type { Request, Response } from "express";
import type { Env } from "../../config/env";
import { parseCookieHeader } from "../../common/session-cookies";
import type { AuthTokenResponse } from "./auth.service";
import { AuthService } from "./auth.service";
import { OIDC_ADAPTER, type OidcAdapter } from "./oidc-adapter";
import {
  OIDC_COOKIE_TTL_SEC,
  OIDC_STATE_COOKIE,
  assertRedirectUriExact,
  attachOidcStateCookie,
  buildAuthorizationUrl,
  clearOidcStateCookie,
  createPkce,
  oidcConfigured,
  readOidcCookie,
  requireOidcSettings,
  signOidcCookie,
  verifiedEmailFromIdToken,
  verifyOidcIdToken,
} from "./oidc";

@Injectable()
export class OidcService {
  constructor(
    private readonly auth: AuthService,
    private readonly config: ConfigService<Env, true>,
    @Inject(OIDC_ADAPTER) private readonly adapter: OidcAdapter,
  ) {}

  isEnabled(): boolean {
    return oidcConfigured(this.config.get("OMNIVIGIL_OIDC_ISSUER", { infer: true }));
  }

  async start(_req: Request, res: Response): Promise<void> {
    const settings = this.settings();
    const discovery = await this.adapter.discover(settings.issuer);
    const pkce = createPkce();
    const cookie = signOidcCookie(
      {
        state: pkce.state,
        verifier: pkce.verifier,
        nonce: pkce.nonce,
        exp: Math.floor(Date.now() / 1000) + OIDC_COOKIE_TTL_SEC,
      },
      this.cookieSecret(),
    );
    attachOidcStateCookie(res, cookie);
    res.redirect(302, buildAuthorizationUrl(discovery.authorization_endpoint, settings, pkce));
  }

  async callback(req: Request, res: Response): Promise<AuthTokenResponse> {
    const settings = this.settings();
    const query = (req.query ?? {}) as Record<string, unknown>;
    const code = typeof query.code === "string" ? query.code : "";
    const state = typeof query.state === "string" ? query.state : "";
    const redirectCandidate = typeof query.redirect_uri === "string" ? query.redirect_uri : undefined;
    const cookieHeader = headerValue(req.headers.cookie);
    const packed = parseCookieHeader(cookieHeader, OIDC_STATE_COOKIE);
    clearOidcStateCookie(res);
    const pkce = readOidcCookie(packed, this.cookieSecret());
    if (!state || state !== pkce.state) {
      throw new AppError("unauthorized", "oidc state mismatch");
    }
    assertRedirectUriExact(settings.redirectUri, redirectCandidate);
    if (!code) throw new AppError("unauthorized", "oidc authorization code missing");
    const discovery = await this.adapter.discover(settings.issuer);
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: settings.redirectUri,
      client_id: settings.clientId,
      client_secret: settings.clientSecret,
      code_verifier: pkce.verifier,
    });
    const token = await this.adapter.exchangeCode(discovery.token_endpoint, body);
    if (!token.id_token) throw new AppError("unauthorized", "oidc id_token missing");
    const jwks = await this.adapter.jwks(discovery.jwks_uri);
    const payload = await verifyOidcIdToken(token.id_token, {
      issuer: settings.issuer,
      audience: settings.audience,
      nonce: pkce.nonce,
      jwks,
    });
    const email = verifiedEmailFromIdToken(payload);
    return this.auth.loginFromVerifiedEmail(email, "auth.login.oidc");
  }

  private settings() {
    return requireOidcSettings({
      issuer: this.config.get("OMNIVIGIL_OIDC_ISSUER", { infer: true }),
      clientId: this.config.get("OMNIVIGIL_OIDC_CLIENT_ID", { infer: true }),
      clientSecret: this.config.get("OMNIVIGIL_OIDC_CLIENT_SECRET", { infer: true }),
      redirectUri: this.config.get("OMNIVIGIL_OIDC_REDIRECT_URI", { infer: true }),
      audience: this.config.get("OMNIVIGIL_OIDC_AUDIENCE", { infer: true }),
    });
  }

  private cookieSecret(): string {
    return this.config.get("OMNIVIGIL_JWT_SECRET", { infer: true });
  }
}

function headerValue(value: string | string[] | undefined): string | undefined {
  if (Array.isArray(value)) return value[0];
  return value;
}
