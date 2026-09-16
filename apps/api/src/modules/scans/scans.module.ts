import { Module } from "@nestjs/common";
import { BlockchainEngine } from "@omnivigil/blockchain-engine";
import { TraditionalEngine } from "@omnivigil/traditional-engine";
import { sharedAnalysisCache } from "@omnivigil/platform";
import { ScanRunnerService } from "./scan-runner.service";
import { ScansController } from "./scans.controller";
import { ScansService } from "./scans.service";

const skipExternal = process.env.OMNIVIGIL_SKIP_EXTERNAL_TOOLS === "true";

@Module({
  controllers: [ScansController],
  providers: [
    ScansService,
    ScanRunnerService,
    {
      provide: BlockchainEngine,
      useFactory: () => new BlockchainEngine({ skipExternalTools: skipExternal, cache: sharedAnalysisCache }),
    },
    {
      provide: TraditionalEngine,
      useFactory: () => new TraditionalEngine({ skipExternalTools: skipExternal, cache: sharedAnalysisCache }),
    },
  ],
  exports: [ScansService, ScanRunnerService],
})
export class ScansModule {}
