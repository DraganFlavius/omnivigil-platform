import "./instrument";
import { Logger, RequestMethod } from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import { NestFactory } from "@nestjs/core";
import { DocumentBuilder, SwaggerModule } from "@nestjs/swagger";
import type { NestExpressApplication } from "@nestjs/platform-express";
import type { Request, Response } from "express";
import helmet from "helmet";
import { json, urlencoded } from "express";
import { Logger as PinoLogger } from "nestjs-pino";
import { AppModule } from "./app.module";
import { AppExceptionFilter } from "./common/http-exception.filter";
import { hydrateSecretsFromManager } from "./common/secrets-bootstrap";
import type { Env } from "./config/env";
import { loadEnv } from "./config/env";
import {
  assertProductionIdentityFromEnv,
  assertProductionRoleLiveIfRequired,
} from "./config/production-guard";
import { toOpenApi31 } from "./openapi-31";
import { PrismaService } from "./prisma/prisma.service";

async function bootstrap(): Promise<void> {
  await hydrateSecretsFromManager();
  const env = loadEnv();
  assertProductionIdentityFromEnv(env);
  const app = await NestFactory.create<NestExpressApplication>(AppModule, {
    bufferLogs: true,
    rawBody: true,
    bodyParser: false,
  });
  app.useLogger(app.get(PinoLogger));
  app.use(
    helmet({
      contentSecurityPolicy: {
        useDefaults: true,
        directives: {
          "script-src": ["'self'"],
          "style-src": ["'self'", "'unsafe-inline'"],
          "img-src": ["'self'", "data:"],
          "connect-src": ["'self'"],
        },
      },
      referrerPolicy: { policy: "no-referrer" },
      frameguard: { action: "deny" },
    }),
  );
  app.useGlobalFilters(new AppExceptionFilter());
  app.use(json({ limit: "2mb" }));
  app.use(urlencoded({ limit: "64kb", extended: false }));

  const config = app.get(ConfigService<Env, true>);
  const origins = config
    .get("OMNIVIGIL_CORS_ORIGINS", { infer: true })
    .split(",")
    .map((origin) => origin.trim())
    .filter(Boolean);
  app.enableCors({
    origin: origins,
    credentials: true,
    allowedHeaders: [
      "Authorization",
      "Content-Type",
      "X-API-Key",
      "X-Omnivigil-CSRF",
      "X-Request-Id",
      "X-Omnivigil-Ingest-Key",
      "X-Omnivigil-Timestamp",
      "X-Omnivigil-Signature",
    ],
  });

  app.setGlobalPrefix("v1", {
    exclude: [
      { path: "health", method: RequestMethod.GET },
      { path: "ready", method: RequestMethod.GET },
      { path: "metrics", method: RequestMethod.GET },
      { path: "docs", method: RequestMethod.GET },
      { path: "openapi.json", method: RequestMethod.GET },
    ],
  });

  const openapi = new DocumentBuilder()
    .setTitle("OmniVigil API")
    .setDescription(
      "Ethical vulnerability intelligence control plane (OpenAPI 3.1). Findings are tenant-scoped and reported to the asset owner only. This API never generates or executes exploits.",
    )
    .setVersion("0.1.0")
    .addBearerAuth({ type: "http", scheme: "bearer", bearerFormat: "JWT" }, "bearer")
    .addApiKey({ type: "apiKey", in: "header", name: "X-API-Key" }, "apiKey")
    .build();
  const document = toOpenApi31(
    SwaggerModule.createDocument(app, openapi) as unknown as Record<string, unknown>,
  );

  const http = app.getHttpAdapter().getInstance();
  http.get("/openapi.json", (_req: Request, res: Response) => {
    res.json(document);
  });
  http.get("/docs", (_req: Request, res: Response) => {
    res.type("html").send(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <title>OmniVigil API</title>
  <style>
    body { font-family: ui-sans-serif, system-ui, sans-serif; margin: 2rem; color: #e7e5e4; background: #0c0a09; }
    a { color: #38bdf8; }
    pre { background: #1c1917; padding: 1rem; overflow: auto; border-radius: 8px; }
    .muted { color: #a8a29e; }
  </style>
</head>
<body>
  <h1>OmniVigil API</h1>
  <p class="muted">OpenAPI 3.1 &middot; owner-only findings &middot; no exploit generation. This page is self-hosted (air-gap safe).</p>
  <p><a href="/openapi.json">/openapi.json</a></p>
  <pre id="spec">loading…</pre>
  <script>
    fetch("/openapi.json").then(r => r.json()).then(spec => {
      const paths = Object.keys(spec.paths || {}).sort().map(p => p + "  " + Object.keys(spec.paths[p]).join(", "));
      document.getElementById("spec").textContent = (spec.openapi || "") + "\\n" + (spec.info && spec.info.title) + "\\n\\n" + paths.join("\\n");
    }).catch(err => { document.getElementById("spec").textContent = String(err); });
  </script>
</body>
</html>`);
  });

  const host = config.get("OMNIVIGIL_HTTP_HOST", { infer: true });
  const port = config.get("OMNIVIGIL_HTTP_PORT", { infer: true });
  await assertProductionRoleLiveIfRequired(env, app.get(PrismaService));
  await app.listen(port, host);
  Logger.log(`OmniVigil API listening on http://${host}:${port}`, "Bootstrap");
}

bootstrap().catch((error: unknown) => {
  console.error(error);
  process.exit(1);
});
