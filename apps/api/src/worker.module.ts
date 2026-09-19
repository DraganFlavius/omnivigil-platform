import { Module } from "@nestjs/common";
import { ConfigModule } from "@nestjs/config";
import { LoggerModule } from "nestjs-pino";
import { loadEnv } from "./config/env";
import { DestinationDispatchService } from "./modules/destinations/destination-dispatch.service";
import { WatchSchedulerService } from "./modules/watches/watch-scheduler.service";
import { ScanRunnerService } from "./modules/scans/scan-runner.service";
import { PrismaModule } from "./prisma/prisma.module";
import { sharedPinoHttpRedaction } from "./observability/pino-redact";

/**
 * Worker process module. HTTP AppModule must not import this file.
 * Analysis engines run in engine-child.js — this process holds Prisma only.
 */
@Module({
  imports: [
    ConfigModule.forRoot({
      isGlobal: true,
      envFilePath: [".env", "../../.env"],
      validate: (raw) => loadEnv(raw),
    }),
    LoggerModule.forRoot({
      pinoHttp: {
        level: process.env.OMNIVIGIL_LOG_LEVEL ?? "info",
        ...sharedPinoHttpRedaction(),
        transport:
          process.env.NODE_ENV === "production"
            ? undefined
            : { target: "pino-pretty", options: { singleLine: true } },
      },
    }),
    PrismaModule,
  ],
  providers: [ScanRunnerService, DestinationDispatchService, WatchSchedulerService],
})
export class WorkerModule {}
