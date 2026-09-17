import { describe, expect, it } from "vitest";
import { createHmac } from "node:crypto";
import { ingest } from "./ingest.js";
import { runWorkflow } from "./workflow.js";
import { parseGithubEvent, verifyHmacSha256 } from "./webhooks.js";
import { bytecodeChanged } from "./onchain.js";
import { readJwtPayload, validateOidcClaims } from "./sso.js";
import { shouldPurge } from "./retention.js";
import { buildFindingAlert } from "./alerts.js";
import type { Asset } from "@omnivigil/core";
import type { EngineJobResult } from "./types.js";

const now = new Date();
const tenant = "11111111-1111-4111-8111-111111111111";
const project = "22222222-2222-4222-8222-222222222222";

function asset(partial: Partial<Asset> & Pick<Asset, "id" | "name" | "type">): Asset {
  return {
    tenantId: tenant,
    projectId: project,
    description: null,
    config: { chainId: 1, address: "0x0000000000000000000000000000000000000001" },
    createdAt: now,
    updatedAt: now,
    createdBy: null,
    updatedBy: null,
    deletedAt: null,
    chainId: partial.type === "contract" ? 1 : null,
    address: partial.type === "contract" ? "0x0000000000000000000000000000000000000001" : null,
    ...partial,
  } as Asset;
}

describe("ingest", () => {
  it("splits contract vs traditional assets for orchestrated scans", () => {
    const contract = asset({ id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", name: "Vault", type: "contract" });
    const web = asset({
      id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
      name: "Portal",
      type: "web_app",
      config: { baseUrl: "https://app.example", environment: "production" },
    });
    const split = ingest("orchestrated", [contract, web]);
    expect(split.blockchain.map((a) => a.id)).toEqual([contract.id]);
    expect(split.traditional.map((a) => a.id)).toEqual([web.id]);
  });
});

describe("runWorkflow", () => {
  it("runs ingest → parallel engines → correlate → refine → graph → report", async () => {
    const contract = asset({ id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", name: "Vault", type: "contract" });
    const web = asset({
      id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
      name: "Portal",
      type: "web_app",
      config: { baseUrl: "https://app.example", environment: "production" },
    });
    const result = await runWorkflow({
      tenantName: "Acme",
      projectName: "Portal",
      engine: "orchestrated",
      trigger: "api",
      assets: [contract, web],
      async scanBlockchain(a): Promise<EngineJobResult> {
        return {
          engine: "blockchain",
          asset: a,
          findings: [
            {
              detectorId: "reentrancy-cei",
              title: "Reentrancy",
              description: "CEI violation",
              severity: "critical",
              confidence: 90,
              cweIds: ["CWE-841"],
              swcIds: ["SWC-107"],
              owaspCategories: [],
              location: { kind: "contract", chainId: 1, address: "0x0000000000000000000000000000000000000001" },
              impact: "drain",
              recommendation: "checks-effects-interactions",
              references: ["https://swcregistry.io/docs/SWC-107"],
              evidence: { detectorId: "reentrancy-cei" },
              falsePositiveProbability: 8,
            },
          ],
          attackPaths: [],
        };
      },
      async scanTraditional(a): Promise<EngineJobResult> {
        return {
          engine: "traditional",
          asset: a,
          findings: [
            {
              detectorId: "xss-dom",
              title: "XSS",
              description: "innerHTML",
              severity: "high",
              confidence: 80,
              cweIds: ["CWE-79"],
              swcIds: [],
              owaspCategories: ["A03:2021-Injection"],
              location: { kind: "source", filePath: "app.ts", startLine: 4, endLine: 4 },
              impact: "script",
              recommendation: "textContent",
              references: ["https://cwe.mitre.org/data/definitions/79.html"],
              evidence: { detectorId: "xss-dom" },
              falsePositiveProbability: 15,
            },
          ],
          attackPaths: [],
        };
      },
    });
    expect(Object.keys(result.stages)).toEqual(
      expect.arrayContaining(["ingest", "engines", "deduplicate", "ai_refine", "attack_graph", "compliance", "report"]),
    );
    expect(result.findings.some((f) => f.detectorId === "xss-dom")).toBe(true);
    expect(result.findings.some((f) => f.detectorId === "reentrancy-cei")).toBe(true);
    expect(result.findings.every((f) => f.priorityScore >= 1)).toBe(true);
    expect(result.findings.every((f) => f.ownerAction.length > 0)).toBe(true);
    expect(result.findings.every((f) => (f.complianceMappings?.length ?? 0) > 0)).toBe(true);
    expect(result.observability.aiTokens).toBeGreaterThan(0);
    expect(result.observability.agents.length).toBeGreaterThan(0);
    expect(result.findings.find((f) => f.detectorId === "reentrancy-cei")?.complianceMappings?.some((m) => m.framework === "mica")).toBe(true);
    expect(result.report.body).toMatch(/Executive Summary/);
    expect(JSON.stringify(result)).not.toMatch(/exploit payload/i);
  });
});

describe("webhooks, sso, retention, alerts", () => {
  it("verifies GitHub HMAC and scans on push", () => {
    const raw = "{\"ref\":\"refs/heads/main\"}";
    const secret = "supersecret";
    const header = `sha256=${createHmac("sha256", secret).update(raw).digest("hex")}`;
    expect(verifyHmacSha256(raw, secret, header)).toBe(true);
    expect(parseGithubEvent("push", { ref: "refs/heads/main" }).shouldScan).toBe(true);
    expect(parseGithubEvent("ping", {}).shouldScan).toBe(false);
  });

  it("validates OIDC claims against tenant config", () => {
    const payload = Buffer.from(JSON.stringify({ iss: "https://idp.example", aud: "omnivigil", exp: 4_000_000_000 })).toString("base64url");
    const token = `hdr.${payload}.sig`;
    const claims = readJwtPayload(token);
    expect(claims.iss).toBe("https://idp.example");
    validateOidcClaims(claims, { provider: "oidc", oidcIssuer: "https://idp.example", oidcClientId: "omnivigil", oidcAudience: "omnivigil" });
  });

  it("retains audit conceptually and flags old records", () => {
    expect(shouldPurge(new Date("2020-01-01"), 365, new Date("2026-09-16"))).toBe(true);
    expect(shouldPurge(new Date("2026-09-01"), 365, new Date("2026-09-16"))).toBe(false);
  });

  it("builds alerts without exploit details", () => {
    const alert = buildFindingAlert({
      channel: "slack",
      targetUrl: "https://hooks.example/slack",
      title: "Reentrancy",
      severity: "critical",
      priorityScore: 90,
      projectName: "Vault",
    });
    expect(alert.body).not.toMatch(/payload/i);
  });

  it("detects bytecode hash changes", () => {
    expect(bytecodeChanged("aaa", "bbb")).toBe(true);
    expect(bytecodeChanged("aaa", "aaa")).toBe(false);
  });
});
