import { describe, expect, it } from "vitest";
import { AppError } from "./errors.js";
import { createAssetSchema, createScanSchema, findingLocationSchema } from "./schemas.js";
import { assertTenantScope, isTerminalFindingStatus, parseFinding } from "./validation.js";

const now = new Date("2026-09-15T12:00:00.000Z");

const validFinding = {
  id: "11111111-1111-4111-8111-111111111111",
  tenantId: "22222222-2222-4222-8222-222222222222",
  projectId: "33333333-3333-4333-8333-333333333333",
  assetId: "44444444-4444-4444-8444-444444444444",
  scanId: "55555555-5555-4555-8555-555555555555",
  title: "Reentrancy in withdraw",
  description: "External call precedes balance update.",
  severity: "critical" as const,
  confidence: 92,
  cweIds: ["CWE-841"],
  swcIds: ["SWC-107"],
  owaspCategories: ["SC01"],
  location: {
    kind: "contract" as const,
    chainId: 1,
    address: "0x0000000000000000000000000000000000000001",
    functionSelector: "0x3ccfd60b",
  },
  impact: "Attacker can drain the vault.",
  recommendation: "Follow checks-effects-interactions; add a reentrancy guard.",
  references: ["https://swcregistry.io/docs/SWC-107"],
  evidence: { detector: "reentrancy", confidenceModel: "static" },
  falsePositiveProbability: 8,
  status: "open" as const,
  createdAt: now,
  updatedAt: now,
  createdBy: "66666666-6666-4666-8666-666666666666",
  updatedBy: null,
};

describe("parseFinding", () => {
  it("accepts a well-formed finding", () => {
    const finding = parseFinding(validFinding);
    expect(finding.severity).toBe("critical");
    expect(finding.confidence).toBe(92);
    expect(finding.priorityScore).toBeGreaterThan(0);
    expect(finding.ownerAction.length).toBeGreaterThan(0);
  });

  it("rejects confidence outside 0–100", () => {
    expect(() => parseFinding({ ...validFinding, confidence: 101 })).toThrow(AppError);
    expect(() => parseFinding({ ...validFinding, falsePositiveProbability: -1 })).toThrow(
      AppError,
    );
  });

  it("rejects a missing tenant id", () => {
    expect(() => parseFinding({ ...validFinding, tenantId: undefined })).toThrow(AppError);
  });

  it("rejects inverted source line ranges", () => {
    const parsed = findingLocationSchema.safeParse({
      kind: "source",
      filePath: "src/Vault.sol",
      startLine: 40,
      endLine: 12,
    });
    expect(parsed.success).toBe(false);
  });
});

describe("assertTenantScope", () => {
  it("throws tenant_mismatch when ids differ", () => {
    try {
      assertTenantScope("aaa", "bbb");
      expect.unreachable();
    } catch (error) {
      expect(error).toBeInstanceOf(AppError);
      expect((error as AppError).code).toBe("tenant_mismatch");
    }
  });
});

describe("createAssetSchema", () => {
  it("requires type-specific config", () => {
    const ok = createAssetSchema.safeParse({
      name: "Vault",
      type: "contract",
      config: { chainId: 1, address: "0x0000000000000000000000000000000000000001" },
    });
    expect(ok.success).toBe(true);

    const bad = createAssetSchema.safeParse({
      name: "Vault",
      type: "contract",
      config: { baseUrl: "https://example.com" },
    });
    expect(bad.success).toBe(false);

    const badRpc = createAssetSchema.safeParse({
      name: "Vault",
      type: "contract",
      config: {
        chainId: 1,
        address: "0x0000000000000000000000000000000000000001",
        rpcUrl: "https://evil.example/rpc",
      },
    });
    expect(badRpc.success).toBe(false);
  });

  it("accepts a web app with inline sources", () => {
    const parsed = createAssetSchema.safeParse({
      name: "Portal",
      type: "web_app",
      config: {
        baseUrl: "https://app.example.com",
        environment: "production",
        sources: { "src/app.ts": "export const x = 1;" },
      },
    });
    expect(parsed.success).toBe(true);
  });

  it("accepts an API asset with an OpenAPI document and GraphQL SDL", () => {
    const parsed = createAssetSchema.safeParse({
      name: "Users API",
      type: "api",
      config: {
        baseUrl: "https://api.example.com",
        openApiDocument: '{"openapi":"3.0.3","paths":{}}',
        graphqlSdl: "type Query { me: User }",
      },
    });
    expect(parsed.success).toBe(true);
  });

  it("accepts a Solana program when vm is solana", () => {
    const parsed = createAssetSchema.safeParse({
      name: "Anchor Vault",
      type: "contract",
      config: {
        chainId: 101,
        address: "So11111111111111111111111111111111111111112",
        vm: "solana",
        sources: { "src/lib.rs": "use anchor_lang::prelude::*;" },
      },
    });
    expect(parsed.success).toBe(true);
  });
});

describe("createScanSchema", () => {
  it("accepts a project-wide blockchain scan", () => {
    const parsed = createScanSchema.parse({
      projectId: validFinding.projectId,
      engine: "blockchain",
    });
    expect(parsed.assetId).toBeUndefined();
  });

  it("accepts a traditional engine scan", () => {
    const parsed = createScanSchema.parse({
      projectId: validFinding.projectId,
      engine: "traditional",
    });
    expect(parsed.engine).toBe("traditional");
  });

  it("accepts an orchestrated dual-engine scan", () => {
    const parsed = createScanSchema.parse({
      projectId: validFinding.projectId,
      engine: "orchestrated",
      trigger: "git_push",
    });
    expect(parsed.engine).toBe("orchestrated");
    expect(parsed.trigger).toBe("git_push");
  });

  it("accepts optional dashboard sources as path/content pairs", () => {
    const parsed = createScanSchema.parse({
      projectId: validFinding.projectId,
      engine: "orchestrated",
      trigger: "manual",
      sources: [{ path: "apps/security-dashboard/src/app.tsx", content: "export const x = 1;" }],
    });
    expect(parsed.sources?.["apps/security-dashboard/src/app.tsx"]).toBe("export const x = 1;");
  });

  it("rejects a source file that is not ts/tsx/js/jsx", () => {
    expect(() =>
      createScanSchema.parse({
        projectId: validFinding.projectId,
        engine: "traditional",
        sources: [{ path: "apps/security-dashboard/note.md", content: "# no" }],
      }),
    ).toThrow();
  });
});

describe("isTerminalFindingStatus", () => {
  it("treats open and confirmed as non-terminal", () => {
    expect(isTerminalFindingStatus("open")).toBe(false);
    expect(isTerminalFindingStatus("confirmed")).toBe(false);
    expect(isTerminalFindingStatus("remediated")).toBe(true);
    expect(isTerminalFindingStatus("suppressed")).toBe(true);
  });
});
