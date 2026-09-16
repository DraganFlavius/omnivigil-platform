import { PriorityQueue, scanPriority } from "./queue.js";

export interface PoolTask<R> {
  id: string;
  priority: number;
  run: () => Promise<R>;
}

export interface PoolResult<R> {
  id: string;
  status: "fulfilled" | "rejected";
  value?: R;
  reason?: string;
}

/**
 * Bounded worker pool that always pulls the highest-priority waiting job.
 */
export class WorkerPool {
  constructor(private readonly concurrency = Number(process.env.OMNIVIGIL_WORKER_CONCURRENCY ?? 4)) {}

  async runAll<R>(tasks: Array<PoolTask<R>>): Promise<Array<PoolResult<R>>> {
    const queue = new PriorityQueue<PoolTask<R>>();
    for (const task of tasks) {
      queue.enqueue({ id: task.id, priority: task.priority, payload: task });
    }
    const results: Array<PoolResult<R>> = [];
    const workers = Array.from({ length: Math.max(1, this.concurrency) }, async () => {
      while (queue.size > 0) {
        const job = queue.dequeue();
        if (!job) return;
        try {
          const value = await job.payload.run();
          results.push({ id: job.id, status: "fulfilled", value });
        } catch (error) {
          results.push({
            id: job.id,
            status: "rejected",
            reason: error instanceof Error ? error.message : String(error),
          });
        }
      }
    });
    await Promise.all(workers);
    return results;
  }
}

export { scanPriority };
