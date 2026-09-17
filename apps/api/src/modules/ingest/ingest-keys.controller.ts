import { Body, Controller, Delete, Get, Param, ParseUUIDPipe, Post } from "@nestjs/common";
import { ApiOperation, ApiTags } from "@nestjs/swagger";
import { createIngestKeySchema, type AuthenticatedPrincipal } from "@omnivigil/core";
import { Auth } from "../../common/auth.decorator";
import { CurrentUser } from "../../common/current-user.decorator";
import { ZodPipe } from "../../common/zod-pipe";
import { IngestService } from "./ingest.service";

@ApiTags("ingest-keys")
@Controller("ingest-keys")
export class IngestKeysController {
  constructor(private readonly ingest: IngestService) {}

  @Post()
  @Auth("finding:ingest")
  @ApiOperation({ summary: "Create a tenant ingest key. Raw secret is returned once." })
  create(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Body(new ZodPipe(createIngestKeySchema)) body: unknown,
  ) {
    return this.ingest.createKey(user, body);
  }

  @Get()
  @Auth("finding:ingest")
  @ApiOperation({ summary: "List ingest keys. Raw secrets are never returned." })
  list(@CurrentUser() user: AuthenticatedPrincipal) {
    return this.ingest.listKeys(user);
  }

  @Delete(":id")
  @Auth("finding:ingest")
  @ApiOperation({ summary: "Revoke an ingest key." })
  revoke(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
  ) {
    return this.ingest.revokeKey(user, id);
  }
}
