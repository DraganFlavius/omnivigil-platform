import { Controller, Get, Header } from "@nestjs/common";
import { ApiOperation, ApiTags } from "@nestjs/swagger";
import type { AuthenticatedPrincipal } from "@omnivigil/core";
import { Auth } from "../../common/auth.decorator";
import { CurrentUser } from "../../common/current-user.decorator";
import { Roles } from "../../common/roles.decorator";
import { TenantExportService } from "./tenant-export.service";

@ApiTags("tenant")
@Controller("tenant")
export class TenantExportController {
  constructor(private readonly exports: TenantExportService) {}

  @Get("export")
  @Auth("tenant:read")
  @Roles("owner")
  @Header("content-disposition", 'attachment; filename="omnivigil-tenant-export.json"')
  @ApiOperation({
    summary: "Owner-only JSON export of tenant, projects, assets, findings, and 90d audit page checksums.",
  })
  export(@CurrentUser() user: AuthenticatedPrincipal) {
    return this.exports.export(user);
  }
}
