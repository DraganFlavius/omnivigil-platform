import { Module } from "@nestjs/common";
import { EvidencePacksController } from "./evidence-packs.controller";
import { EvidencePacksService } from "./evidence-packs.service";

@Module({
  controllers: [EvidencePacksController],
  providers: [EvidencePacksService],
})
export class EvidencePacksModule {}
