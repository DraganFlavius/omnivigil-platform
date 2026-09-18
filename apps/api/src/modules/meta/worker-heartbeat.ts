export const DEFAULT_WORKER_ID = "default";
export const WORKER_STALE_MS = 60_000;

export function isWorkerAlive(lastHeartbeatAt: Date | null, nowMs = Date.now()): boolean {
  if (!lastHeartbeatAt) return false;
  return nowMs - lastHeartbeatAt.getTime() <= WORKER_STALE_MS;
}

export async function touchWorkerHeartbeat(
  prisma: {
    workerHeartbeat: {
      upsert: (args: {
        where: { id: string };
        create: { id: string; heartbeatAt: Date };
        update: { heartbeatAt: Date };
      }) => Promise<unknown>;
    };
  },
  workerId = DEFAULT_WORKER_ID,
): Promise<void> {
  const now = new Date();
  await prisma.workerHeartbeat.upsert({
    where: { id: workerId },
    create: { id: workerId, heartbeatAt: now },
    update: { heartbeatAt: now },
  });
}
