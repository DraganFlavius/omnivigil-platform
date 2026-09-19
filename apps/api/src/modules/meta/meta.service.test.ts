import { describe, expect, it } from "vitest";
import { PERMISSION_KEY } from "../../common/require-permission.decorator";
import { MetaController } from "./meta.controller";
import { isWorkerAlive, WORKER_STALE_MS } from "./meta.service";

describe("MetaService worker alive", () => {
  it("alive=false when heartbeat is missing or older than 60s", () => {
    const now = Date.parse("2026-09-19T00:00:00.000Z");
    expect(isWorkerAlive(null, now)).toBe(false);
    expect(isWorkerAlive(new Date(now - WORKER_STALE_MS - 1), now)).toBe(false);
    expect(isWorkerAlive(new Date(now - WORKER_STALE_MS), now)).toBe(true);
    expect(isWorkerAlive(new Date(now - 10_000), now)).toBe(true);
  });
});

describe("MetaController RBAC", () => {
  it("GET /v1/meta/worker is available to any member who can read scans", () => {
    expect(Reflect.getMetadata(PERMISSION_KEY, MetaController.prototype.worker)).toBe("scan:read");
  });

  it("GET /v1/meta/flags is authenticated (asset:read)", () => {
    expect(Reflect.getMetadata(PERMISSION_KEY, MetaController.prototype.flags)).toBe("asset:read");
  });
});
