export interface PrioritizedJob<T> {
  id: string;
  /** Higher is more urgent. Asset criticality (1–10) plus optional scan weight. */
  priority: number;
  enqueuedAt: number;
  payload: T;
}

/**
 * Binary-heap priority queue. High-criticality assets pre-empt routine scans
 * at scheduling time (in-flight work is not cancelled).
 */
export class PriorityQueue<T> {
  private heap: Array<PrioritizedJob<T>> = [];

  get size(): number {
    return this.heap.length;
  }

  enqueue(job: Omit<PrioritizedJob<T>, "enqueuedAt"> & { enqueuedAt?: number }): void {
    this.heap.push({ ...job, enqueuedAt: job.enqueuedAt ?? Date.now() });
    this.bubbleUp(this.heap.length - 1);
  }

  dequeue(): PrioritizedJob<T> | undefined {
    if (this.heap.length === 0) return undefined;
    const top = this.heap[0]!;
    const last = this.heap.pop()!;
    if (this.heap.length > 0) {
      this.heap[0] = last;
      this.sink(0);
    }
    return top;
  }

  peek(): PrioritizedJob<T> | undefined {
    return this.heap[0];
  }

  private compare(a: PrioritizedJob<T>, b: PrioritizedJob<T>): number {
    if (a.priority !== b.priority) return b.priority - a.priority;
    return a.enqueuedAt - b.enqueuedAt;
  }

  private bubbleUp(index: number): void {
    while (index > 0) {
      const parent = Math.floor((index - 1) / 2);
      if (this.compare(this.heap[index]!, this.heap[parent]!) >= 0) break;
      const tmp = this.heap[parent]!;
      this.heap[parent] = this.heap[index]!;
      this.heap[index] = tmp;
      index = parent;
    }
  }

  private sink(index: number): void {
    const n = this.heap.length;
    while (true) {
      const left = index * 2 + 1;
      const right = left + 1;
      let best = index;
      if (left < n && this.compare(this.heap[left]!, this.heap[best]!) < 0) best = left;
      if (right < n && this.compare(this.heap[right]!, this.heap[best]!) < 0) best = right;
      if (best === index) break;
      const tmp = this.heap[index]!;
      this.heap[index] = this.heap[best]!;
      this.heap[best] = tmp;
      index = best;
    }
  }
}

export function scanPriority(assetCriticality: number, priorityWeight = 5): number {
  const c = Math.max(1, Math.min(10, Math.round(assetCriticality)));
  const w = Math.max(1, Math.min(10, Math.round(priorityWeight)));
  return c * 10 + w;
}
