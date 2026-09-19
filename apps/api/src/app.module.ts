import { Module } from "@nestjs/common";
import { ConfigModule } from "@nestjs/config";
import { context, trace } from "@opentelemetry/api";
import { LoggerModule } from "nestjs-pino";
import { loadEnv } from "./config/env";
import { AssetsModule } from "./modules/assets/assets.module";
import { AuditModule } from "./modules/audit/audit.module";
import { AuthModule } from "./modules/auth/auth.module";
import { DashboardModule } from "./modules/dashboard/dashboard.module";
import { DestinationsModule } from "./modules/destinations/destinations.module";
import { FindingsModule } from "./modules/findings/findings.module";
import { HealthModule } from "./modules/health/health.module";
import { MetaModule } from "./modules/meta/meta.module";
import { OpsModule } from "./modules/ops/ops.module";
import { ProjectsModule } from "./modules/projects/projects.module";
import { ReportsModule } from "./modules/reports/reports.module";
import { ScansModule } from "./modules/scans/scans.module";
import { TenantsModule } from "./modules/tenants/tenants.module";
import { WatchesModule } from "./modules/watches/watches.module";
import { PrismaModule } from "./prisma/prisma.module";
import { APP_INTERCEPTOR } from "@nestjs/core";
import { RateLimiter } from "@omnivigil/platform";
import { EvidencePacksModule } from "./modules/evidence/evidence-packs.module";
import { IngestModule } from "./modules/ingest/ingest.module";
import { MembersModule } from "./modules/members/members.module";
import { RateLimitInterceptor } from "./common/rate-limit.interceptor";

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
        genReqId: (req) => {
          const header = req.headers["x-request-id"];
          return typeof header === "string" ? header : crypto.randomUUID();
        },
        mixin: () => {
          const span = trace.getSpan(context.active());
          if (!span) return {};
          const spanContext = span.spanContext();
          return { trace_id: spanContext.traceId, span_id: spanContext.spanId };
        },
        redact: {
          paths: [
            "req.headers.authorization",
            "req.headers[\"x-api-key\"]",
            "req.headers[\"x-omnivigil-ingest-key\"]",
            "req.headers[\"x-omnivigil-signature\"]",
          ],
          censor: "[redacted]",
        },
        transport:
          process.env.NODE_ENV === "production"
            ? undefined
            : { target: "pino-pretty", options: { singleLine: true } },
      },
    }),
    PrismaModule,
    AuthModule,
    TenantsModule,
    MembersModule,
    ProjectsModule,
    AssetsModule,
    ScansModule,
    FindingsModule,
    ReportsModule,
    DashboardModule,
    DestinationsModule,
    WatchesModule,
    AuditModule,
    OpsModule,
    HealthModule,
    MetaModule,
    EvidencePacksModule,
    IngestModule,
  ],
  providers: [
    {
      provide: RateLimiter,
      useFactory: () =>
        new RateLimiter({
          tenantPerMinute: Number(process.env.OMNIVIGIL_RATE_LIMIT_TENANT_PER_MIN ?? 300),
          userPerMinute: Number(process.env.OMNIVIGIL_RATE_LIMIT_USER_PER_MIN ?? 120),
          ipPerMinute: Number(process.env.OMNIVIGIL_RATE_LIMIT_IP_PER_MIN ?? 60),
          scanCreatePerMinute: Number(process.env.OMNIVIGIL_RATE_LIMIT_SCAN_PER_MIN ?? 20),
        }),
    },
    {
      provide: APP_INTERCEPTOR,
      useClass: RateLimitInterceptor,
    },
  ],
})
export class AppModule {}
