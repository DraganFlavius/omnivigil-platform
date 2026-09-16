import { Module } from "@nestjs/common";
import { ScansModule } from "../scans/scans.module";
import { OpsController } from "./ops.controller";
import { OpsService } from "./ops.service";

@Module({
  imports: [ScansModule],
  controllers: [OpsController],
  providers: [OpsService],
})
export class OpsModule {}
