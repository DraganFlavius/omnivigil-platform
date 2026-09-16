import { Global, Module } from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import { JwtModule } from "@nestjs/jwt";
import { AuthGuard } from "../../common/auth.guard";
import { PermissionsGuard } from "../../common/permissions.guard";
import type { Env } from "../../config/env";
import { AuthController } from "./auth.controller";
import { AuthService } from "./auth.service";

@Global()
@Module({
  imports: [
    JwtModule.registerAsync({
      inject: [ConfigService],
      useFactory: (config: ConfigService<Env, true>) => ({
        secret: config.get("OMNIVIGIL_JWT_SECRET", { infer: true }),
        signOptions: {
          issuer: config.get("OMNIVIGIL_JWT_ISSUER", { infer: true }),
          audience: config.get("OMNIVIGIL_JWT_AUDIENCE", { infer: true }),
          expiresIn: config.get("OMNIVIGIL_JWT_TTL_SECONDS", { infer: true }),
        },
        verifyOptions: {
          issuer: config.get("OMNIVIGIL_JWT_ISSUER", { infer: true }),
          audience: config.get("OMNIVIGIL_JWT_AUDIENCE", { infer: true }),
        },
      }),
    }),
  ],
  controllers: [AuthController],
  providers: [AuthService, AuthGuard, PermissionsGuard],
  exports: [AuthService, AuthGuard, PermissionsGuard, JwtModule],
})
export class AuthModule {}
