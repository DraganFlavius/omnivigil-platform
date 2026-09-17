import { Body, Controller, Get, Header, Param, ParseUUIDPipe, Post, Query, Res } from "@nestjs/common";
import { ApiOperation, ApiTags } from "@nestjs/swagger";
import { createReportSchema, listReportsQuerySchema, type AuthenticatedPrincipal } from "@omnivigil/core";
import type { Response } from "express";
import { Auth } from "../../common/auth.decorator";
import { CurrentUser } from "../../common/current-user.decorator";
import { ZodPipe } from "../../common/zod-pipe";
import { ReportsService } from "./reports.service";

@ApiTags("reports")
@Controller("reports")
export class ReportsController {
  constructor(private readonly reports: ReportsService) {}

  @Post()
  @Auth("report:create")
  @ApiOperation({
    summary: "Compile an owner-only report (markdown, JSON evidence pack, CSV, SARIF, or PDF) from tenant findings.",
  })
  create(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Body(new ZodPipe(createReportSchema)) body: unknown,
  ) {
    return this.reports.create(user, body);
  }

  @Get()
  @Auth("report:read")
  @ApiOperation({ summary: "List reports for the current tenant." })
  list(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Query(new ZodPipe(listReportsQuerySchema)) query: unknown,
  ) {
    return this.reports.list(user, query);
  }

  @Get(":id/download")
  @Auth("report:read")
  @ApiOperation({ summary: "Download the report body in its native format." })
  async download(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
    @Res() res: Response,
  ) {
    const file = await this.reports.download(user, id);
    res.setHeader("content-type", file.contentType);
    res.setHeader("content-disposition", `attachment; filename="${file.filename}"`);
    res.send(file.bytes);
  }

  @Get(":id")
  @Auth("report:read")
  @ApiOperation({ summary: "Get a stored report (PDF body is base64)." })
  @Header("cache-control", "no-store")
  get(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Param("id", new ParseUUIDPipe({ version: "4" })) id: string,
  ) {
    return this.reports.get(user, id);
  }
}
