import { Body, Controller, Delete, Get, Param, ParseUUIDPipe, Patch, Post } from "@nestjs/common";
import { ApiOperation, ApiTags } from "@nestjs/swagger";
import {
  createAssetSchema,
  ownershipDnsBodySchema,
  ownershipSigBodySchema,
  updateAssetSchema,
  type AuthenticatedPrincipal,
} from "@omnivigil/core";
import { Auth } from "../../common/auth.decorator";
import { CurrentUser } from "../../common/current-user.decorator";
import { ZodPipe } from "../../common/zod-pipe";
import { AssetsService } from "./assets.service";
import { GithubImportService } from "./github-import.service";

@ApiTags("assets")
@Controller()
export class AssetsController {
  constructor(
    private readonly assets: AssetsService,
    private readonly githubImport: GithubImportService,
  ) {}

  @Post("projects/:projectId/assets")
  @Auth("asset:create")
  @ApiOperation({ summary: "Register an asset under a project." })
  create(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("projectId", new ParseUUIDPipe({ version: "4" })) projectId: string,
    @Body(new ZodPipe(createAssetSchema)) body: unknown,
  ) {
    return this.assets.create(user, projectId, body);
  }

  @Post("projects/:projectId/assets/:assetId/import-github")
  @Auth("scan:create")
  @ApiOperation({
    summary: "Clone an allowlisted GitHub repo server-side and enqueue an orchestrated scan of dashboard sources.",
  })
  importGithub(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("projectId", new ParseUUIDPipe({ version: "4" })) projectId: string,
    @Param("assetId", new ParseUUIDPipe({ version: "4" })) assetId: string,
    @Body() body: unknown,
  ) {
    return this.githubImport.importDashboard(user, projectId, assetId, body);
  }

  @Get("projects/:projectId/assets")
  @Auth("asset:read")
  list(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("projectId", new ParseUUIDPipe({ version: "4" })) projectId: string,
  ) {
    return this.assets.list(user, projectId);
  }

  @Get("assets/:id")
  @Auth("asset:read")
  get(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
  ) {
    return this.assets.get(user, id);
  }

  @Patch("assets/:id")
  @Auth("asset:update")
  update(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
    @Body(new ZodPipe(updateAssetSchema)) body: unknown,
  ) {
    return this.assets.update(user, id, body);
  }

  @Post("assets/:id/ownership/dns")
  @Auth("asset:update")
  @ApiOperation({ summary: "Issue or verify a DNS TXT ownership token for the asset hostname." })
  ownershipDns(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
    @Body(new ZodPipe(ownershipDnsBodySchema)) body: unknown,
  ) {
    return this.assets.ownershipDns(user, id, body);
  }

  @Post("assets/:id/ownership/sig")
  @Auth("asset:update")
  @ApiOperation({
    summary: "Verify EOA personal_sign ownership. Contract wallets / Gnosis Safe are not supported.",
  })
  ownershipSig(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
    @Body(new ZodPipe(ownershipSigBodySchema)) body: unknown,
  ) {
    return this.assets.ownershipSig(user, id, body);
  }

  @Post("assets/:id/ownership/demo")
  @Auth("asset:update")
  @ApiOperation({ summary: "Local-demo break-glass ownership. Disabled unless OMNIVIGIL_ALLOW_UNVERIFIED_ASSETS=true." })
  ownershipDemo(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
  ) {
    return this.assets.ownershipDemo(user, id);
  }

  @Delete("assets/:id")
  @Auth("asset:delete")
  remove(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
  ) {
    return this.assets.remove(user, id);
  }
}
