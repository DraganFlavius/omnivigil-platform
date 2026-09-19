import { describe, expect, it, vi } from "vitest";
import { AppError } from "@omnivigil/core";
import { DestinationsService } from "./destinations.service";
import { DestinationDispatchService } from "./destination-dispatch.service";
import { encryptSecret } from "../../common/crypto";
import type { AuthenticatedPrincipal } from "@omnivigil/core";

const tenantId = "11111111-1111-4111-8111-111111111111";
const userId = "22222222-2222-4222-8222-222222222222";
const destId = "44444444-4444-4444-8444-444444444444";
const projectId = "22222222-2222-4222-8222-222222222222";
const scanId = "33333333-3333-4333-8333-333333333333";
const sarifId = "55555555-5555-4555-8555-555555555555";
const pepper = "p".repeat(32);

const owner: AuthenticatedPrincipal = {
  userId,
  tenantId,
  email: "owner@example.com",
  name: "Owner",
  role: "owner",
  authMethod: "jwt",
};

describe("email destination create", () => {
  it("create email dest → GET hides nothing secret (no secret field)", async () => {
    let stored: Record<string, unknown> | undefined;
    const prisma = {
      withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
        fn({
          tenantDestination: {
            findFirst: async () => null,
            count: async () => 0,
            findMany: async () => [
              {
                id: destId,
                tenantId,
                type: "email",
                url: "owner@example.com",
                secretHash: stored?.secretHash,
                keyPrefix: "email",
                events: ["scan.completed", "finding.regressed"],
                createdBy: userId,
                createdAt: new Date("2026-09-19T00:00:00.000Z"),
                disabledAt: null,
              },
            ],
            create: async ({ data }: { data: Record<string, unknown> }) => {
              stored = data;
              return {
                id: destId,
                tenantId,
                ...data,
                events: ["scan.completed", "finding.regressed"],
                createdBy: userId,
                createdAt: new Date("2026-09-19T00:00:00.000Z"),
                disabledAt: null,
              };
            },
          },
          auditEvent: { create: async () => ({}) },
        } as never),
    };
    const service = new DestinationsService(prisma as never, {
      get: (key: string) => (key === "OMNIVIGIL_API_KEY_PEPPER" ? pepper : ""),
    } as never);
    const created = await service.create(owner, { type: "email", address: "owner@example.com" });
    expect(created.type).toBe("email");
    expect(created.url).toBe("owner@example.com");
    expect(created).not.toHaveProperty("secret");
    const listed = await service.list(owner);
    expect(listed[0]).not.toHaveProperty("secret");
    expect(listed[0]).not.toHaveProperty("secretHash");
    expect(JSON.stringify(listed)).not.toMatch(/enc:v1:|secret/i);
  });

  it("invalid address → 422", async () => {
    const service = new DestinationsService({} as never, { get: () => pepper } as never);
    try {
      await service.create(owner, { type: "email", address: "not-an-email" });
      throw new Error("expected unprocessable");
    } catch (error) {
      expect((error as AppError).code).toBe("unprocessable");
      expect((error as AppError).httpStatus).toBe(422);
    }
  });
});

describe("email digest dispatch", () => {
  it("dispatch with unset SMTP → audit success sink=log, no throw", async () => {
    const audits: Array<{ action: string; metadata: Record<string, unknown> }> = [];
    const info = vi.fn();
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
                type: "email",
                url: "owner@example.com",
                secretHash: encryptSecret("email-no-secret", pepper),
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
    const service = new DestinationDispatchService(prisma as never, {
      get: (key: string) => {
        if (key === "OMNIVIGIL_API_KEY_PEPPER") return pepper;
        if (key === "OMNIVIGIL_SMTP_URL") return "";
        if (key === "OMNIVIGIL_MAIL_WEBHOOK") return "";
        return undefined;
      },
    } as never);
    await service.dispatchAfterScan({
      tenantId,
      projectId,
      scanId,
      tenantName: "Acme",
      projectName: "Portal",
      actorUserId: null,
      newFindings: [
        {
          fingerprint: "aa".repeat(16),
          detectorId: "secrets-hardcoded",
          severity: "high",
          confidence: 90,
        },
      ],
      regressedFindings: [],
      sarifReportId: sarifId,
      logger: { info } as never,
    });
    expect(audits.some((row) => row.action === "destination.dispatch.success")).toBe(true);
    const success = audits.find((row) => row.action === "destination.dispatch.success");
    expect(success?.metadata.sink).toBe("log");
    expect(info).toHaveBeenCalled();
    const logged = JSON.stringify(info.mock.calls);
    expect(logged).toContain("secrets-hardcoded");
    expect(logged).not.toMatch(/AKIA|snippet|password=/i);
  });

  it("second scan same open fingerprint → no second completed digest", async () => {
    const audits: Array<{ action: string; metadata: Record<string, unknown> }> = [];
    const info = vi.fn();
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
                type: "email",
                url: "owner@example.com",
                secretHash: encryptSecret("email-no-secret", pepper),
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
    const service = new DestinationDispatchService(prisma as never, {
      get: (key: string) => {
        if (key === "OMNIVIGIL_API_KEY_PEPPER") return pepper;
        return "";
      },
    } as never);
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
      logger: { info } as never,
    });
    expect(audits.filter((row) => row.metadata.event === "scan.completed")).toHaveLength(0);
    expect(info).not.toHaveBeenCalled();
  });
});
