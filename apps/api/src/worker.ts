import "./instrument";
import { Logger } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { WorkerModule } from "./worker.module";
import { hydrateSecretsFromManager } from "./common/secrets-bootstrap";
import { ScanRunnerService } from "./modules/scans/scan-runner.service";
import { listenMetrics } from "./observability/metrics-server";

const log = new Logger("Worker");

async function sleep(ms: number): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

async function bootstrap(): Promise<void> {
  await hydrateSecretsFromManager();
  const app = await NestFactory.createApplicationContext(WorkerModule, { bufferLogs: false });
  const runner = app.get(ScanRunnerService);
  const pollMs = Number(process.env.OMNIVIGIL_WORKER_POLL_MS ?? 2000);
  const metricsPort = Number(process.env.OMNIVIGIL_METRICS_PORT ?? 9464);
  const metricsServer = listenMetrics(metricsPort);
  let stopping = false;

  const shutdown = async (signal: string) => {
    if (stopping) return;
    stopping = true;
    log.log(`received ${signal}, draining then exit`);
    metricsServer.close();
    await app.close();
    process.exit(0);
  };
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
  process.on("SIGINT", () => void shutdown("SIGINT"));

  log.log(`scan worker polling every ${pollMs}ms; metrics on :${metricsPort}/metrics`);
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
