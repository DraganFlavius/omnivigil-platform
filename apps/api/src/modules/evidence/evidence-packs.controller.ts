import { Body, Controller, Get, Param, ParseUUIDPipe, Post, Query, Res } from "@nestjs/common";
import { ApiOperation, ApiTags } from "@nestjs/swagger";
import {
  createEvidencePackSchema,
  listEvidencePacksQuerySchema,
  type AuthenticatedPrincipal,
} from "@omnivigil/core";
import type { Response } from "express";
import { Auth } from "../../common/auth.decorator";
import { CurrentUser } from "../../common/current-user.decorator";
import { ZodPipe } from "../../common/zod-pipe";
import { EvidencePacksService } from "./evidence-packs.service";

@ApiTags("evidence-packs")
@Controller("evidence-packs")
export class EvidencePacksController {
  constructor(private readonly packs: EvidencePacksService) {}

  @Post()
  @Auth("compliance:export")
  @ApiOperation({
    summary: "Build a signed ZIP evidence pack (JSON, PDF, mapping matrix, audit log) for auditors.",
  })
  create(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Body(new ZodPipe(createEvidencePackSchema)) body: unknown,
  ) {
    return this.packs.create(user, body);
  }

  @Get()
  @Auth("compliance:export")
  @ApiOperation({ summary: "List evidence packs for the current tenant (metadata only)." })
  list(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Query(new ZodPipe(listEvidencePacksQuerySchema)) query: unknown,
  ) {
    return this.packs.list(user, query);
  }

  @Get(":id/download")
  @Auth("compliance:export")
  @ApiOperation({ summary: "Download the signed ZIP evidence pack." })
  async download(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
    @Res() res: Response,
  ) {
    const file = await this.packs.download(user, id);
    res.setHeader("content-type", "application/zip");
    res.setHeader("content-disposition", `attachment; filename="${file.filename}"`);
    res.setHeader("x-content-sha256", file.sha256);
    res.send(file.bytes);
  }
}
