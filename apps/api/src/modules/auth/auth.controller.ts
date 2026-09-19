import { Body, Controller, Delete, Get, HttpCode, Param, ParseUUIDPipe, Post, Req, Res } from "@nestjs/common";
import { ApiCreatedResponse, ApiOkResponse, ApiOperation, ApiTags } from "@nestjs/swagger";
import {
  acceptInviteSchema,
  createApiKeySchema,
  createTenantSchema,
  loginSchema,
  oidcLoginSchema,
  switchTenantSchema,
  type AuthenticatedPrincipal,
} from "@omnivigil/core";
import type { Request, Response } from "express";
import { Auth } from "../../common/auth.decorator";
import { CurrentUser } from "../../common/current-user.decorator";
import { attachSessionCookies, clearSessionCookies } from "../../common/session-cookies";
import { ZodPipe } from "../../common/zod-pipe";
import { AuthService, type AuthTokenResponse } from "./auth.service";
import { clientIpFromRequest } from "./auth-throttle";
import { OidcService } from "./oidc.service";

@ApiTags("auth")
@Controller("auth")
export class AuthController {
  constructor(
    private readonly auth: AuthService,
    private readonly oidc: OidcService,
  ) {}

  @Post("register")
  @ApiOperation({ summary: "Create a tenant and its owner user, then issue a JWT." })
  @ApiCreatedResponse({ description: "Tenant created." })
  async register(
    @Body(new ZodPipe(createTenantSchema)) body: unknown,
    @Res({ passthrough: true }) res: Response,
  ) {
    return this.withSessionCookies(res, await this.auth.register(body));
  }

  @Post("login")
  @HttpCode(200)
  @ApiOperation({ summary: "Authenticate with email and password." })
  @ApiOkResponse({ description: "JWT issued." })
  async login(
    @Req() req: Request,
    @Body(new ZodPipe(loginSchema)) body: unknown,
    @Res({ passthrough: true }) res: Response,
  ) {
    return this.withSessionCookies(
      res,
      await this.auth.login(body, { clientIp: clientIpFromRequest(req) }),
    );
  }

  @Post("invite/accept")
  @HttpCode(200)
  @ApiOperation({ summary: "Accept a one-time invite token and issue a session cookie." })
  @ApiOkResponse({ description: "Invite accepted; JWT issued." })
  async acceptInvite(
    @Req() req: Request,
    @Body(new ZodPipe(acceptInviteSchema)) body: unknown,
    @Res({ passthrough: true }) res: Response,
  ) {
    return this.withSessionCookies(
      res,
      await this.auth.acceptInvite(body, { clientIp: clientIpFromRequest(req) }),
    );
  }

  @Get("oidc/start")
  @ApiOperation({ summary: "Redirect a human to the configured OIDC IdP (authorization code + PKCE)." })
  async oidcStart(@Req() req: Request, @Res() res: Response): Promise<void> {
    await this.auth.throttleOidcStartIp(clientIpFromRequest(req));
    await this.oidc.start(req, res);
  }

  @Get("oidc/callback")
  @ApiOperation({
    summary: "OIDC callback. Maps a verified email to an existing user (JIT off) and issues the session cookie.",
  })
  @ApiOkResponse({ description: "Session issued." })
  async oidcCallback(@Req() req: Request, @Res({ passthrough: true }) res: Response) {
    return this.withSessionCookies(res, await this.oidc.callback(req, res));
  }

  @Post("oidc")
  @ApiOperation({ summary: "Exchange a tenant-scoped OIDC ID token for an OmniVigil JWT (JWKS verification is the IdP integration worker)." })
  @ApiOkResponse({ description: "JWT issued." })
  async loginOidc(
    @Body(new ZodPipe(oidcLoginSchema)) body: unknown,
    @Res({ passthrough: true }) res: Response,
  ) {
    return this.withSessionCookies(res, await this.auth.loginOidc(body));
  }

  @Post("saml/acs")
  @ApiOperation({ summary: "SAML 2.0 Assertion Consumer Service hook." })
  samlAcs() {
    return this.auth.samlAcs();
  }

  @Get("me")
  @Auth("tenant:read")
  @ApiOperation({ summary: "Return the authenticated principal." })
  me(@CurrentUser() user: AuthenticatedPrincipal) {
    return user;
  }

  @Get("memberships")
  @Auth("tenant:read")
  @ApiOperation({ summary: "List tenant memberships for the current user." })
  memberships(@CurrentUser() user: AuthenticatedPrincipal) {
    return this.auth.listMemberships(user);
  }

  @Post("logout")
  @Auth("tenant:read")
  @ApiOperation({ summary: "Clear the session cookies and append auth.logout." })
  async logout(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Res({ passthrough: true }) res: Response,
  ) {
    await this.auth.logout(user);
    clearSessionCookies(res);
    return { ok: true };
  }

  @Post("switch-tenant")
  @Auth("tenant:read")
  @ApiOperation({ summary: "Switch the active tenant and re-issue a JWT." })
  async switchTenant(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Body(new ZodPipe(switchTenantSchema)) body: unknown,
    @Res({ passthrough: true }) res: Response,
  ) {
    return this.withSessionCookies(res, await this.auth.switchTenant(user, body));
  }

  @Post("api-keys")
  @Auth("apikey:create")
  @ApiOperation({ summary: "Create an API key. The raw secret is returned once." })
  createApiKey(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Body(new ZodPipe(createApiKeySchema)) body: unknown,
  ) {
    return this.auth.createApiKey(user, body);
  }

  @Get("api-keys")
  @Auth("apikey:create")
  @ApiOperation({ summary: "List API keys for the current user (prefix only)." })
  listApiKeys(@CurrentUser() user: AuthenticatedPrincipal) {
    return this.auth.listApiKeys(user);
  }

  @Delete("api-keys/:id")
  @Auth("apikey:revoke")
  @ApiOperation({ summary: "Revoke an API key." })
  revokeApiKey(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
  ) {
    return this.auth.revokeApiKey(user, id);
  }

  private withSessionCookies(res: Response, result: AuthTokenResponse) {
    const csrfToken = attachSessionCookies(res, result.accessToken, result.expiresIn);
    return { ...result, csrfToken };
  }
}
