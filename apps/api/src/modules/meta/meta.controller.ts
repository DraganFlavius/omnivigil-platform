import { Controller, Get } from "@nestjs/common";
import { ApiOperation, ApiTags } from "@nestjs/swagger";
import type { AuthenticatedPrincipal } from "@omnivigil/core";
import { Auth } from "../../common/auth.decorator";
import { CurrentUser } from "../../common/current-user.decorator";
import { MetaService } from "./meta.service";

@ApiTags("meta")
@Controller("meta")
export class MetaController {
  constructor(private readonly meta: MetaService) {}

  @Get("worker")
  @Auth("scan:read")
  @ApiOperation({ summary: "Worker process liveness and this tenant's scan queue." })
  worker(@CurrentUser() user: AuthenticatedPrincipal) {
    return this.meta.worker(user);
  }

  @Get("flags")
  @Auth("asset:read")
  @ApiOperation({ summary: "Authenticated control-plane flags for the current session." })
  flags() {
    return this.meta.flags();
  }

  @Get("quota")
  @Auth("scan:read")
  @ApiOperation({ summary: "Pilot scan and asset quota usage for the current tenant." })
  quota(@CurrentUser() user: AuthenticatedPrincipal) {
    return this.meta.quota(user);
  }
}
