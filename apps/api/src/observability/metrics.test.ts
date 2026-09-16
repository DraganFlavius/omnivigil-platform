import { describe, expect, it } from "vitest";
import {
  observeScan,
  observeQueueWait,
  recordAiAgent,
  recordFinding,
  renderPrometheus,
  setQueueDepth,
} from "./metrics";

describe("prometheus domain metrics", () => {
  it("renders scan, finding, queue, worker, and AI series", async () => {
    observeScan("orchestrated", "succeeded", 2.5);
    observeQueueWait(0.8);
    setQueueDepth(3);
    recordFinding("high", "traditional");
    recordFinding("critical", "blockchain");
    recordAiAgent("ConfidenceAdjuster", 42, 0.01);

    const body = await renderPrometheus();
    expect(body).toMatch(/omnivigil_scan_duration_seconds/);
    expect(body).toMatch(/omnivigil_findings_identified_total/);
    expect(body).toMatch(/severity="high"/);
    expect(body).toMatch(/engine="blockchain"/);
    expect(body).toMatch(/omnivigil_scan_queue_depth/);
    expect(body).toMatch(/omnivigil_scan_queue_latency_seconds/);
    expect(body).toMatch(/omnivigil_workers_active/);
    expect(body).toMatch(/omnivigil_ai_agent_tokens_total/);
    expect(body).toMatch(/omnivigil_ai_agent_latency_seconds/);
    expect(body).not.toMatch(/tenant/);
  });
});
