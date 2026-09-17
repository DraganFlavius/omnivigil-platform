import { describe, expect, it, vi } from "vitest";
import { encryptSecret } from "../../common/crypto";
import { DestinationDispatchService } from "./destination-dispatch.service";
import { signDestinationBody } from "@omnivigil/orchestrator";

const tenantId = "11111111-1111-4111-8111-111111111111";
const projectId = "22222222-2222-4222-8222-222222222222";
const scanId = "33333333-3333-4333-8333-333333333333";
const destId = "44444444-4444-4444-8444-444444444444";
const sarifId = "55555555-5555-4555-8555-555555555555";
const pepper = "p".repeat(32);
const secret = "whsec_owner_shared_secret";

describe("DestinationDispatchService", () => {
  it("does not send finding.regressed on a second open fingerprint", async () => {
    const audits: Array<{ action: string; metadata: Record<string, unknown> }> = [];
    const fetchImpl = vi.fn().mockResolvedValue(new Response("ok", { status: 200 }));
    const prisma = {
      withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
        fn({
          report: {
            findFirst: async () => ({ id: sarifId }),
            create: async () => ({ id: sarifId }),
          },
          tenantDestination: {
            findMany: async () => [
              {
                id: destId,
                tenantId,
                type: "webhook",
                url: "https://hooks.example.com/ov",
                secretHash: encryptSecret(secret, pepper),
                events: ["scan.completed", "finding.regressed"],
              },
            ],
          },
          auditEvent: {
            create: async ({ data }: { data: { action: string; metadata: Record<string, unknown> } }) => {
              audits.push(data);
              return {};
            },
          },
        } as never),
    };
    const service = new DestinationDispatchService(prisma as never, { get: () => pepper } as never);
    await service.dispatchAfterScan({
      tenantId,
      projectId,
      scanId,
      tenantName: "Acme",
      projectName: "Portal",
      actorUserId: null,
      newFindings: [],
      regressedFindings: [],
      sarifReportId: sarifId,
      fetchImpl: fetchImpl as unknown as typeof fetch,
      lookup: async () => ["203.0.113.10"],
    });
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    const raw = String(fetchImpl.mock.calls[0]?.[1]?.body);
    expect(JSON.parse(raw).event).toBe("scan.completed");
    expect(JSON.parse(raw).findings).toEqual([]);
    expect(raw).not.toContain("finding.regressed");
    expect(audits.every((row) => row.action === "destination.dispatch.success")).toBe(true);
    const expected = signDestinationBody(secret, raw);
    expect((fetchImpl.mock.calls[0]?.[1]?.headers as Record<string, string>)["x-omnivigil-signature"]).toBe(expected);
  });
});
