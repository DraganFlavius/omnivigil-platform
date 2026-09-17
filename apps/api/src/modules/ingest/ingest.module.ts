import { Module } from "@nestjs/common";
import { IngestController } from "./ingest.controller";
import { IngestKeysController } from "./ingest-keys.controller";
import { IngestService } from "./ingest.service";

@Module({
  controllers: [IngestKeysController, IngestController],
  providers: [IngestService],
})
export class IngestModule {}
