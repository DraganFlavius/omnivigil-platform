import { Module } from "@nestjs/common";
import { ScansModule } from "../scans/scans.module";
import { AssetsController } from "./assets.controller";
import { AssetsService } from "./assets.service";
import { GithubImportService } from "./github-import.service";

@Module({
  imports: [ScansModule],
  controllers: [AssetsController],
  providers: [AssetsService, GithubImportService],
})
export class AssetsModule {}
