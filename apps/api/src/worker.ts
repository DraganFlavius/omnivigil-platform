import "./instrument";
import { Logger } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { AppModule } from "./app.module";
import { hydrateSecretsFromManager } from "./common/secrets-bootstrap";
import { ScanRunnerService } from "./modules/scans/scan-runner.service";

const log = new Logger("Worker");

async function sleep(ms: number): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

async function bootstrap(): Promise<void> {
  await hydrateSecretsFromManager();
  const app = await NestFactory.createApplicationContext(AppModule, { bufferLogs: true });
  const runner = app.get(ScanRunnerService);
  const pollMs = Number(process.env.OMNIVIGIL_WORKER_POLL_MS ?? 2000);
  let stopping = false;

  const shutdown = async (signal: string) => {
    if (stopping) return;
    stopping = true;
    log.log(`received ${signal}, draining then exit`);
    await app.close();
    process.exit(0);
  };
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
  process.on("SIGINT", () => void shutdown("SIGINT"));

  log.log(`scan worker polling every ${pollMs}ms (owner-only, no exploit execution)`);
  while (!stopping) {
    try {
      const worked = await runner.drainOnce();
      if (!worked) await sleep(pollMs);
    } catch (error: unknown) {
      log.error(error instanceof Error ? error.stack ?? error.message : String(error));
      await sleep(pollMs);
    }
  }
}

bootstrap().catch((error: unknown) => {
  console.error(error);
  process.exit(1);
});
