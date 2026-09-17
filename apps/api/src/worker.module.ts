import { Module } from "@nestjs/common";
import { ConfigModule } from "@nestjs/config";
import { LoggerModule } from "nestjs-pino";
import { BlockchainEngine } from "@omnivigil/blockchain-engine";
import { TraditionalEngine } from "@omnivigil/traditional-engine";
import { sharedAnalysisCache } from "@omnivigil/platform";
import { loadEnv } from "./config/env";
import { DestinationDispatchService } from "./modules/destinations/destination-dispatch.service";
import { WatchSchedulerService } from "./modules/watches/watch-scheduler.service";
import { ScanRunnerService } from "./modules/scans/scan-runner.service";
import { PrismaModule } from "./prisma/prisma.module";

const skipExternal = process.env.OMNIVIGIL_SKIP_EXTERNAL_TOOLS === "true";

/**
 * Worker process module. HTTP AppModule must not import this file or the engines.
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
        transport:
          process.env.NODE_ENV === "production"
            ? undefined
            : { target: "pino-pretty", options: { singleLine: true } },
      },
    }),
    PrismaModule,
  ],
  providers: [
    ScanRunnerService,
    DestinationDispatchService,
    WatchSchedulerService,
    {
      provide: BlockchainEngine,
      useFactory: () => new BlockchainEngine({ skipExternalTools: skipExternal, cache: sharedAnalysisCache }),
    },
    {
      provide: TraditionalEngine,
      useFactory: () => new TraditionalEngine({ skipExternalTools: skipExternal, cache: sharedAnalysisCache }),
    },
  ],
})
export class WorkerModule {}
