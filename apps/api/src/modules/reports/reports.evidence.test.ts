import { describe, expect, it } from "vitest";
import {
  fingerprintFromFindingParts,
  type AuthenticatedPrincipal,
  type Finding,
} from "@omnivigil/core";
import { compileReport } from "@omnivigil/reporting";
import { PERMISSION_KEY } from "../../common/require-permission.decorator";
import { PermissionsGuard } from "../../common/permissions.guard";
import { toActionableFinding } from "./report-compile";
import { ReportsController } from "./reports.controller";
import { ReportsService } from "./reports.service";

const tenantId = "11111111-1111-4111-8111-111111111111";
const userId = "22222222-2222-4222-8222-222222222222";
const projectId = "33333333-3333-4333-8333-333333333333";
const scanId = "55555555-5555-4555-8555-555555555555";
const reportId = "66666666-6666-4666-8666-666666666666";
const assetId = "44444444-4444-4444-8444-444444444444";
const now = new Date("2026-09-16T00:00:00.000Z");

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

function reflector(permission: string | undefined) {
  return { getAllAndOverride: () => permission } as never;
}
function context(user: AuthenticatedPrincipal) {
  return {
    getHandler: () => ({}),
    getClass: () => ({}),
    switchToHttp: () => ({ getRequest: () => ({ user }) }),
  } as never;
}

const finding: Finding = {
  id: "77777777-7777-4777-8777-777777777777",
  tenantId,
  projectId,
  assetId,
  scanId,
  title: "DOM XSS sink",
  description: "Untrusted HTML sink.",
  severity: "high",
  confidence: 80,
  cweIds: ["CWE-79"],
  swcIds: [],
  owaspCategories: [],
  location: { kind: "source", filePath: "app.ts", startLine: 4, endLine: 4 },
  impact: "script in origin",
  recommendation: "Use textContent.",
  references: [],
  evidence: { detectorId: "xss-innerhtml", parser: "ts-ast" },
  falsePositiveProbability: 18,
  status: "open",
  ackedAt: null,
  ackedBy: null,
  statusReason: null,
  statusChangedAt: null,
  statusChangedBy: null,
  exploitability: 8,
  impactScore: 8,
  assetCriticality: 9,
  priorityScore: 58,
  ownerAction: "Replace innerHTML with textContent.",
  patchSnippet: null,
  clusterKey: "xss",
  complianceMappings: [],
  engine: "traditional",
  detectorId: "xss-innerhtml",
  detectorVersion: "1",
  fingerprint: fingerprintFromFindingParts({
    detectorId: "xss-innerhtml",
    location: { kind: "source", filePath: "app.ts", startLine: 4, endLine: 4 },
    assetId,
  }),
  chainId: null,
  selector: null,
  functionName: null,
  firstSeenScanId: scanId,
  lastSeenScanId: scanId,
  consensusCount: 1,
  enginesAgreeing: ["traditional"],
  createdAt: now,
  updatedAt: now,
  createdBy: null,
  updatedBy: null,
};

describe("SARIF download citations", () => {
  it("download bytes include fingerprints.omnivigil and ruleId", async () => {
    const rendered = compileReport(
      {
        title: "OmniVigil SARIF",
        tenantName: "Acme",
        projectName: "Portal",
        generatedAt: now,
        tenantId,
        projectId,
        scanId,
        findings: [toActionableFinding(finding, "Portal", "web_app")],
        clusters: [],
        attackPaths: [],
        timeline: [],
      },
      "sarif",
    );
    const prisma = {
      withTenant: async (_tid: string, fn: (tx: never) => Promise<unknown>) =>
        fn({
          report: {
            findFirst: async () => ({
              id: reportId,
              tenantId,
              projectId,
              scanId,
              title: rendered.title,
              summary: rendered.summary,
              status: "final",
              format: "sarif",
              body: rendered.body,
              storageUri: null,
              createdAt: now,
              updatedAt: now,
              createdBy: userId,
              updatedBy: userId,
              deletedAt: null,
            }),
          },
          auditEvent: { create: async () => ({}) },
        } as never),
    };
    const service = new ReportsService(prisma as never);
    const file = await service.download(owner, reportId);
    const text = file.bytes.toString("utf8");
    expect(text).toContain('"ruleId": "xss-innerhtml"');
    expect(text).toContain(`"omnivigil": "${finding.fingerprint}"`);
    expect(text).toContain('"detectorVersion": "1"');
  });
});

describe("report download RBAC", () => {
  it("analyst and viewer keep report:read download; roles are not widened", () => {
    expect(Reflect.getMetadata(PERMISSION_KEY, ReportsController.prototype.download)).toBe("report:read");
    expect(Reflect.getMetadata(PERMISSION_KEY, ReportsController.prototype.create)).toBe("report:create");
    const guard = new PermissionsGuard(reflector("report:read"));
    expect(guard.canActivate(context(analyst))).toBe(true);
    expect(guard.canActivate(context(viewer))).toBe(true);
    expect(guard.canActivate(context(owner))).toBe(true);
    const createGuard = new PermissionsGuard(reflector("report:create"));
    expect(createGuard.canActivate(context(analyst))).toBe(true);
    expect(() => createGuard.canActivate(context(viewer))).toThrow();
  });
});
