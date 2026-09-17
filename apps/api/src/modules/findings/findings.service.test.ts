import { describe, expect, it } from "vitest";
import { decideFindingPersist } from "../scans/finding-ingest";
import { FindingsController } from "./findings.controller";
import { FindingsService } from "./findings.service";
import { PERMISSION_KEY } from "../../common/require-permission.decorator";
import { ROLES_KEY } from "../../common/roles.decorator";
import { PermissionsGuard } from "../../common/permissions.guard";
import { RolesGuard } from "../../common/roles.guard";
import type { AuthenticatedPrincipal } from "@omnivigil/core";

const tenantId = "11111111-1111-4111-8111-111111111111";
const userId = "22222222-2222-4222-8222-222222222222";
const findingId = "33333333-3333-4333-8333-333333333333";
const projectId = "44444444-4444-4444-8444-444444444444";
const assetId = "55555555-5555-4555-8555-555555555555";
const scanId = "66666666-6666-4666-8666-666666666666";

const owner: AuthenticatedPrincipal = {
  userId,
  tenantId,
  email: "owner@example.com",
  name: "Owner",
  role: "owner",
  authMethod: "jwt",
};
const analyst: AuthenticatedPrincipal = { ...owner, role: "analyst", email: "a@example.com" };
const viewer: AuthenticatedPrincipal = { ...owner, role: "viewer", email: "v@example.com" };

function reflector(value: unknown) {
  return { getAllAndOverride: () => value } as never;
}

function context(user: AuthenticatedPrincipal) {
  return {
    getHandler: () => ({}),
    getClass: () => ({}),
    switchToHttp: () => ({ getRequest: () => ({ user }) }),
  } as never;
}

function findingRow(overrides: Record<string, unknown> = {}) {
  const now = new Date("2026-09-17T12:00:00.000Z");
  return {
    id: findingId,
    tenantId,
    projectId,
    assetId,
    scanId,
    title: "Hardcoded credential in test fixture",
    description: "Fixture finding for status workflow.",
    severity: "high",
    confidence: 80,
    cweIds: ["CWE-798"],
    swcIds: [],
    owaspCategories: [],
    location: { kind: "source", filePath: "src/config.ts", startLine: 4, endLine: 4 },
    impact: "Credential exposure.",
    recommendation: "Load the secret from the owner vault.",
    references: [],
    evidence: { detectorId: "secrets-hardcoded" },
    falsePositiveProbability: 10,
    exploitability: 8,
    impactScore: 8,
    assetCriticality: 8,
    priorityScore: 51,
    ownerAction: "Rotate the credential and store it in the vault.",
    patchSnippet: null,
    clusterKey: "secrets",
    complianceMappings: [],
    engine: "traditional",
    detectorId: "secrets-hardcoded",
    detectorVersion: "1",
    fingerprint: "fp-secrets-hardcoded",
    chainId: null,
    selector: null,
    functionName: null,
    firstSeenScanId: scanId,
    lastSeenScanId: scanId,
    consensusCount: 1,
    enginesAgreeing: ["traditional"],
    status: "open",
    ackedAt: null,
    ackedBy: null,
    statusReason: null,
    statusChangedAt: null,
    statusChangedBy: null,
    createdAt: now,
    updatedAt: now,
    createdBy: null,
    updatedBy: null,
    ...overrides,
  };
}

function mockPrisma(state: {
  row: ReturnType<typeof findingRow> | null;
  events?: Array<Record<string, unknown>>;
  audits?: Array<Record<string, unknown>>;
}) {
  const audits = state.audits ?? [];
  return {
    withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
      fn({
        finding: {
          findFirst: async () => state.row,
          update: async ({ data }: { data: Record<string, unknown> }) => {
            if (!state.row) return null;
            state.row = { ...state.row, ...data, updatedAt: new Date() };
            return state.row;
          },
        },
        auditEvent: {
          create: async ({ data }: { data: Record<string, unknown> }) => {
            audits.push(data);
            return data;
          },
          findMany: async () => state.events ?? [],
        },
      } as never),
    audits,
  };
}

describe("FindingsService status workflow", () => {
  it("analyst PATCH open → false_positive with reason returns 200 and writes finding.status_changed", async () => {
    const prisma = mockPrisma({ row: findingRow() });
    const service = new FindingsService(prisma as never);
    const result = await service.patchStatus(analyst, findingId, {
      status: "false_positive",
      reason: "matches allowlisted test fixture",
    });
    expect(result.status).toBe("false_positive");
    expect(result.statusReason).toBe("matches allowlisted test fixture");
    expect(result.statusChangedBy).toBe(userId);
    expect(prisma.audits).toHaveLength(1);
    expect(prisma.audits[0]).toMatchObject({
      action: "finding.status_changed",
      entityType: "finding",
      entityId: findingId,
      metadata: {
        from: "open",
        to: "false_positive",
        reason: "matches allowlisted test fixture",
      },
    });
    expect(JSON.stringify(prisma.audits[0])).not.toMatch(/AKIA|snippet/i);
  });

  it("rejects suppressed → remediated as unprocessable", async () => {
    const prisma = mockPrisma({ row: findingRow({ status: "suppressed" }) });
    const service = new FindingsService(prisma as never);
    await expect(
      service.patchStatus(analyst, findingId, { status: "remediated", reason: "done" }),
    ).rejects.toMatchObject({ code: "unprocessable", httpStatus: 422 });
    expect(prisma.audits).toHaveLength(0);
  });

  it("404s when the finding is missing", async () => {
    const prisma = mockPrisma({ row: null });
    const service = new FindingsService(prisma as never);
    await expect(
      service.patchStatus(analyst, findingId, { status: "false_positive", reason: "gone" }),
    ).rejects.toMatchObject({ code: "not_found" });
  });

  it("analyst ack is forbidden; owner ack sets ackedAt without changing status", async () => {
    const prisma = mockPrisma({ row: findingRow({ status: "false_positive" }) });
    const service = new FindingsService(prisma as never);
    await expect(service.ack(analyst, findingId, { note: "looks fine" })).rejects.toMatchObject({
      code: "forbidden",
    });
    const acked = await service.ack(owner, findingId, { note: "accepted as noise" });
    expect(acked.status).toBe("false_positive");
    expect(acked.ackedAt).toBeInstanceOf(Date);
    expect(acked.ackedBy).toBe(userId);
    expect(prisma.audits).toHaveLength(1);
    expect(prisma.audits[0]).toMatchObject({
      action: "finding.acked",
      metadata: { note: "accepted as noise" },
    });
  });

  it("lists finding.regressed newest first and ingest does not reopen false_positive", async () => {
    expect(decideFindingPersist({ status: "false_positive" })).toBe("fp_regress");
    const newer = new Date("2026-09-17T14:00:00.000Z");
    const older = new Date("2026-09-17T13:00:00.000Z");
    const prisma = mockPrisma({
      row: findingRow({ status: "false_positive" }),
      events: [
        {
          id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
          tenantId,
          actorUserId: null,
          action: "finding.regressed",
          entityType: "finding",
          entityId: findingId,
          metadata: { fingerprint: "fp-secrets-hardcoded", previousStatus: "false_positive" },
          createdAt: newer,
        },
        {
          id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
          tenantId,
          actorUserId: userId,
          action: "finding.status_changed",
          entityType: "finding",
          entityId: findingId,
          metadata: { from: "open", to: "false_positive", reason: "fixture", snippet: "AKIAIOSFODNN7EXAMPLE" },
          createdAt: older,
        },
      ],
    });
    const service = new FindingsService(prisma as never);
    const { items } = await service.listEvents(analyst, findingId);
    expect(items.map((item) => item.action)).toEqual(["finding.regressed", "finding.status_changed"]);
    expect(items[0]?.metadata).toMatchObject({ previousStatus: "false_positive" });
    expect(JSON.stringify(items)).not.toContain("AKIAIOSFODNN7EXAMPLE");
    expect(JSON.stringify(items)).not.toContain("snippet");
  });
});

describe("FindingsController RBAC", () => {
  it("viewer PATCH /v1/findings/:id is 403", () => {
    expect(Reflect.getMetadata(PERMISSION_KEY, FindingsController.prototype.patchStatus)).toBe(
      "finding:update",
    );
    const guard = new PermissionsGuard(reflector("finding:update"));
    expect(() => guard.canActivate(context(viewer))).toThrow();
    expect(guard.canActivate(context(analyst))).toBe(true);
  });

  it("analyst POST ack is 403; owner is allowed", () => {
    expect(Reflect.getMetadata(ROLES_KEY, FindingsController.prototype.ack)).toEqual(["owner", "admin"]);
    const roles = new RolesGuard(reflector(["owner", "admin"]));
    expect(() => roles.canActivate(context(analyst))).toThrow();
    expect(roles.canActivate(context(owner))).toBe(true);
  });
});
