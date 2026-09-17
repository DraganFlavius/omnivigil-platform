import { Controller, Headers, Post, Req } from "@nestjs/common";
import { ApiOperation, ApiTags } from "@nestjs/swagger";
import type { RawBodyRequest } from "@nestjs/common";
import { AppError } from "@omnivigil/core";
import type { Request } from "express";
import { IngestService } from "./ingest.service";

@ApiTags("ingest")
@Controller("ingest")
export class IngestController {
  constructor(private readonly ingest: IngestService) {}

  @Post("findings")
  @ApiOperation({
    summary:
      "HMAC ingest of analysis findings. Tenant is the ingest key. Does not spawn engines or complete the scan.",
  })
  ingestFindings(
    @Req() req: RawBodyRequest<Request>,
    @Headers("x-omnivigil-ingest-key") ingestKey?: string,
    @Headers("x-omnivigil-timestamp") timestamp?: string,
    @Headers("x-omnivigil-signature") signature?: string,
  ) {
    const raw = req.rawBody?.toString("utf8");
    if (!raw) throw new AppError("validation_error", "missing raw ingest body");
    return this.ingest.ingestFindings({
      ingestKeyHeader: ingestKey,
      timestampHeader: timestamp,
      signatureHeader: signature,
      rawBody: raw,
    });
  }
}
