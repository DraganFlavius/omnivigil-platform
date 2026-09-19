import "./instrument";
import { Logger } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { WorkerModule } from "./worker.module";
import { hydrateSecretsFromManager } from "./common/secrets-bootstrap";
import { loadEnv } from "./config/env";
import {
  assertProductionIdentityFromEnv,
  assertProductionRoleLiveIfRequired,
} from "./config/production-guard";
import { touchWorkerHeartbeat } from "./modules/meta/worker-heartbeat";
import {
  createPrismaWorkerGcStore,
  resolveGcIntervalMs,
  runWorkerGc,
  runWorkerHeartbeatThenGc,
} from "./modules/meta/worker-gc";
import { ScanRunnerService } from "./modules/scans/scan-runner.service";
import { WatchSchedulerService } from "./modules/watches/watch-scheduler.service";
import { listenMetrics } from "./observability/metrics-server";
import { PrismaService } from "./prisma/prisma.service";

const log = new Logger("Worker");

async function sleep(ms: number): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

async function bootstrap(): Promise<void> {
  await hydrateSecretsFromManager();
  const env = loadEnv();
  assertProductionIdentityFromEnv(env);
  const app = await NestFactory.createApplicationContext(WorkerModule, { bufferLogs: false });
  const prisma = app.get(PrismaService);
  await assertProductionRoleLiveIfRequired(env, prisma);
  const runner = app.get(ScanRunnerService);
  const watches = app.get(WatchSchedulerService);
  const pollMs = Number(process.env.OMNIVIGIL_WORKER_POLL_MS ?? 2000);
  const watchTickMs = Number(process.env.OMNIVIGIL_WATCH_TICK_MS ?? 30_000);
  const gcMs = resolveGcIntervalMs(process.env.OMNIVIGIL_GC_MS ?? String(env.OMNIVIGIL_GC_MS));
  const metricsPort = Number(process.env.OMNIVIGIL_METRICS_PORT ?? 9464);
  const metricsServer = listenMetrics(metricsPort);
  const gcStore = createPrismaWorkerGcStore(prisma);
  let stopping = false;
  let lastWatchTick = 0;
  let lastGcTick = 0;

  const heartbeat = () => touchWorkerHeartbeat(prisma);
  const beat = () => {
    void heartbeat().catch((error: unknown) => {
      log.error(error instanceof Error ? error.stack ?? error.message : String(error));
    });
  };
  const maybeGc = async () => {
    if (Date.now() - lastGcTick < gcMs) {
      beat();
      return;
    }
    await runWorkerHeartbeatThenGc({
      heartbeat,
      gc: async () => {
        await runWorkerGc(gcStore);
        lastGcTick = Date.now();
      },
      onGcError: (error) => {
        log.error(
          `worker GC failed (continuing): ${error instanceof Error ? error.stack ?? error.message : String(error)}`,
        );
      },
    });
  };
  beat();
  const heartbeatTimer = setInterval(beat, Math.min(pollMs, 15_000));
  heartbeatTimer.unref();

  const shutdown = async (signal: string) => {
    if (stopping) return;
    stopping = true;
    log.log(`received ${signal}, draining then exit`);
    clearInterval(heartbeatTimer);
    metricsServer.close();
    await app.close();
    process.exit(0);
  };
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
  process.on("SIGINT", () => void shutdown("SIGINT"));

  log.log(
    `scan worker polling every ${pollMs}ms; watches every ${watchTickMs}ms; gc every ${gcMs}ms; metrics on :${metricsPort}/metrics`,
  );
  while (!stopping) {
    try {
      await maybeGc();
      if (Date.now() - lastWatchTick >= watchTickMs) {
        await watches.tick();
        lastWatchTick = Date.now();
      }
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
