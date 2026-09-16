import { Module } from "@nestjs/common";
import { AttackPathsController } from "./attack-paths.controller";
import { DashboardController } from "./dashboard.controller";
import { DashboardService } from "./dashboard.service";

@Module({
  controllers: [DashboardController, AttackPathsController],
  providers: [DashboardService],
})
export class DashboardModule {}
