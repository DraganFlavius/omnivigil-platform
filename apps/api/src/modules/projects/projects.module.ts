import { Module } from "@nestjs/common";
import { ScansModule } from "../scans/scans.module";
import { DemoScanService } from "./demo-scan.service";
import { ProjectsController } from "./projects.controller";
import { ProjectsService } from "./projects.service";

@Module({
  imports: [ScansModule],
  controllers: [ProjectsController],
  providers: [ProjectsService, DemoScanService],
  exports: [ProjectsService],
})
export class ProjectsModule {}
