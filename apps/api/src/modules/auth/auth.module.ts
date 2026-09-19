import { Global, Module } from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import { JwtModule } from "@nestjs/jwt";
import { AuthGuard } from "../../common/auth.guard";
import { PermissionsGuard } from "../../common/permissions.guard";
import { RolesGuard } from "../../common/roles.guard";
import type { Env } from "../../config/env";
import { AuthController } from "./auth.controller";
import { AuthService } from "./auth.service";
import { OIDC_ADAPTER, createLiveOidcAdapter } from "./oidc-adapter";
import { OidcService } from "./oidc.service";

@Global()
@Module({
  imports: [
    JwtModule.registerAsync({
      inject: [ConfigService],
      useFactory: (config: ConfigService<Env, true>) => ({
        secret: config.get("OMNIVIGIL_JWT_SECRET", { infer: true }),
        signOptions: {
          algorithm: "HS256",
          issuer: config.get("OMNIVIGIL_JWT_ISSUER", { infer: true }),
          audience: config.get("OMNIVIGIL_JWT_AUDIENCE", { infer: true }),
          expiresIn: config.get("OMNIVIGIL_SESSION_TTL_SEC", { infer: true }),
        },
        verifyOptions: {
          algorithms: ["HS256"],
          issuer: config.get("OMNIVIGIL_JWT_ISSUER", { infer: true }),
          audience: config.get("OMNIVIGIL_JWT_AUDIENCE", { infer: true }),
        },
      }),
    }),
  ],
  controllers: [AuthController],
  providers: [
    AuthService,
    OidcService,
    { provide: OIDC_ADAPTER, useFactory: createLiveOidcAdapter },
    AuthGuard,
    PermissionsGuard,
    RolesGuard,
  ],
  exports: [AuthService, OidcService, AuthGuard, PermissionsGuard, RolesGuard, JwtModule],
})
export class AuthModule {}
