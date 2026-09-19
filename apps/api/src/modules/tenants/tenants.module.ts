import { Module } from "@nestjs/common";
import { TenantExportController } from "./tenant-export.controller";
import { TenantExportService } from "./tenant-export.service";
import { TenantsController } from "./tenants.controller";
import { TenantsService } from "./tenants.service";

@Module({
  controllers: [TenantsController, TenantExportController],
  providers: [TenantsService, TenantExportService],
  exports: [TenantsService],
})
export class TenantsModule {}
