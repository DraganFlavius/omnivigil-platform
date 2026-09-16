import { Controller, Get, Res } from "@nestjs/common";
import { ApiExcludeController } from "@nestjs/swagger";
import type { Response } from "express";
import { PrismaService } from "../../prisma/prisma.service";
import { prometheusContentType, renderPrometheus, setQueueDepth } from "../../observability/metrics";

@ApiExcludeController()
@Controller()
export class MetricsController {
  constructor(private readonly prisma: PrismaService) {}

  @Get("metrics")
  async metrics(@Res() res: Response): Promise<void> {
    try {
      const depth = await this.prisma.scan.count({ where: { status: "queued" } });
      setQueueDepth(depth);
    } catch {
      // Scrape must still succeed if Postgres is briefly unavailable.
    }
    const body = await renderPrometheus();
    res.setHeader("Content-Type", prometheusContentType());
    res.setHeader("Cache-Control", "no-store");
    res.status(200).send(body);
  }
}
