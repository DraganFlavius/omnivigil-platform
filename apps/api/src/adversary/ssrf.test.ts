import { describe, expect, it, vi } from "vitest";
import {
  createAssetSchema,
  createDestinationSchema,
  createWatchSchema,
} from "@omnivigil/core";
import {
  assertWebhookDispatchTarget,
  buildDestinationPayload,
  deliverDestinationWebhook,
} from "@omnivigil/orchestrator";
import { encryptSecret } from "../common/crypto";
import { AssetsService } from "../modules/assets/assets.service";
import { DestinationDispatchService } from "../modules/destinations/destination-dispatch.service";
import { DestinationsService } from "../modules/destinations/destinations.service";
import { WatchesService } from "../modules/watches/watches.service";

const tenantId = "11111111-1111-4111-8111-111111111111";
const userId = "22222222-2222-4222-8222-222222222222";
const projectId = "33333333-3333-4333-8333-333333333333";
const pepper = "p".repeat(32);
const owner = {
  userId,
  tenantId,
  email: "owner@example.com",
  name: "Owner",
  role: "owner" as const,
  authMethod: "jwt" as const,
};
const secret = "whsec_owner_shared_secret";
const payload = buildDestinationPayload({
  event: "scan.completed",
  tenantId,
  projectId,
  scanId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  findings: [],
  sarifReportId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
});

function unusedPrisma() {
  return {
    withTenant: async () => {
      throw new Error("prisma must not run after SSRF rejection");
    },
  };
}

describe("adversary SSRF", () => {
  it("6. https://127.0.0.1/ is rejected at destination create and dispatch", async () => {
    const loopback = "https://127.0.0.1/";
    expect(createDestinationSchema.safeParse({ type: "webhook", url: loopback, secret }).success).toBe(false);
    const destinations = new DestinationsService(unusedPrisma() as never, { get: () => pepper } as never);
    await expect(destinations.create(owner, { type: "webhook", url: loopback, secret })).rejects.toThrow();
    const fetchImpl = vi.fn();
    const lookup = vi.fn(async () => ["203.0.113.10"]);
    await expect(assertWebhookDispatchTarget(loopback, lookup)).rejects.toThrow();
    const delivered = await deliverDestinationWebhook(
      { url: loopback, secret, payload, timestampSec: 1 },
      fetchImpl as unknown as typeof fetch,
      lookup,
    );
    expect(delivered.delivered).toBe(false);
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("7. https://169.254.169.254/latest/meta-data/ is rejected at dispatch", async () => {
    const metadata = "https://169.254.169.254/latest/meta-data/";
    expect(createDestinationSchema.safeParse({ type: "webhook", url: metadata, secret }).success).toBe(false);
    const fetchImpl = vi.fn();
    const lookup = vi.fn(async () => ["169.254.169.254"]);
    await expect(assertWebhookDispatchTarget(metadata, lookup)).rejects.toThrow();
    const delivered = await deliverDestinationWebhook(
      { url: metadata, secret, payload, timestampSec: 1 },
      fetchImpl as unknown as typeof fetch,
      lookup,
    );
    expect(delivered.delivered).toBe(false);
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("8. hostname that DNS-resolves to 10.0.0.1 is rejected at dispatch", async () => {
    const url = "https://ssrf.example/hook";
    const fetchImpl = vi.fn();
    const lookup = vi.fn(async (hostname: string) => {
      expect(hostname).toBe("ssrf.example");
      return ["10.0.0.1"];
    });
    await expect(assertWebhookDispatchTarget(url, lookup)).rejects.toThrow(/private/i);
    expect(lookup).toHaveBeenCalledWith("ssrf.example");
    const delivered = await deliverDestinationWebhook(
      { url, secret, payload, timestampSec: 1 },
      fetchImpl as unknown as typeof fetch,
      lookup,
    );
    expect(delivered.delivered).toBe(false);
    expect(fetchImpl).not.toHaveBeenCalled();

    const audits: Array<{ action: string }> = [];
    const dispatch = new DestinationDispatchService(
      {
        withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
          fn({
            tenantDestination: {
              findMany: async () => [
                {
                  id: "44444444-4444-4444-8444-444444444444",
                  tenantId,
                  type: "webhook",
                  url,
                  secretHash: encryptSecret(secret, pepper),
                  events: ["scan.completed"],
                },
              ],
            },
            auditEvent: {
              create: async ({ data }: { data: { action: string } }) => {
                audits.push(data);
                return {};
              },
            },
          } as never),
      } as never,
      { get: () => pepper } as never,
    );
    await dispatch.dispatchAfterScan({
      tenantId,
      projectId,
      scanId: payload.scanId,
      tenantName: "Acme",
      projectName: "Portal",
      actorUserId: null,
      newFindings: [],
      regressedFindings: [],
      sarifReportId: payload.sarifDownload.split("/")[3],
      fetchImpl: fetchImpl as unknown as typeof fetch,
      lookup,
    });
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(audits.some((row) => row.action === "destination.dispatch.fail")).toBe(true);
    expect(audits.some((row) => row.action === "destination.dispatch.success")).toBe(false);
  });

  it("9. watch and asset config still cannot accept rpcUrl from the tenant", async () => {
    const watch = createWatchSchema.safeParse({
      projectId,
      cadence: "hourly",
      rpcUrl: "https://evil.example/rpc",
    });
    expect(watch.success).toBe(false);

    const asset = createAssetSchema.safeParse({
      name: "Vault",
      type: "contract",
      config: {
        chainId: 1,
        address: "0x0000000000000000000000000000000000000001",
        rpcUrl: "https://evil.example/rpc",
      },
    });
    expect(asset.success).toBe(false);

    const watches = new WatchesService(unusedPrisma() as never);
    await expect(
      watches.create(owner, { projectId, cadence: "hourly", rpcUrl: "https://evil.example/rpc" }),
    ).rejects.toThrow();

    const assets = new AssetsService(unusedPrisma() as never);
    await expect(
      assets.create(owner, projectId, {
        name: "Vault",
        type: "contract",
        config: {
          chainId: 1,
          address: "0x0000000000000000000000000000000000000001",
          rpcUrl: "https://evil.example/rpc",
        },
      }),
    ).rejects.toThrow();
  });
});
