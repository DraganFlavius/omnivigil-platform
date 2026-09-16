import { describe, expect, it } from "vitest";
import { scanTraditionalSources } from "./engine.js";
import { loadFixture } from "./test-utils.js";
import { mergeFindings, scoreAgreement } from "./confidence.js";
import { makeFinding, sourceLoc } from "./findings.js";
import { parseSemgrepJson } from "./adapters/external.js";
import { createIastCollector } from "./iast/hooks.js";
import { isVersionBelow } from "./sca/advisories.js";
import { TraditionalEngine } from "./engine.js";

function ids(result: { findings: { detectorId: string }[] }): string[] {
  return [...new Set(result.findings.map((f) => f.detectorId))];
}

describe("SAST on known-vulnerable fixtures", () => {
  it("flags XSS, SSRF, open redirect, JWT none, command injection, and privilege flags in TypeScript", async () => {
    const result = await scanTraditionalSources(
      [{ path: "app.ts", content: loadFixture("app.ts") }],
      { asset: { name: "portal", type: "web_app", baseUrl: "https://app.example.com" } },
    );
    expect(ids(result)).toEqual(
      expect.arrayContaining([
        "xss-dom",
        "ssrf-url",
        "open-redirect",
        "jwt-misconfiguration",
        "command-injection",
        "business-privilege-escalation",
      ]),
    );
    const xss = result.findings.find((f) => f.detectorId === "xss-dom")!;
    expect(xss.cweIds).toContain("CWE-79");
    expect(xss.evidence.ethical).toEqual({
      reportToOwnerOnly: true,
      generateExploits: false,
      executeExploits: false,
    });
    expect(result.attackPaths.length).toBeGreaterThan(0);
    expect(result.metadata.ethicalConstraints.generateExploits).toBe(false);
  });

  it("flags Python SSRF, pickle, yaml.load, redirect, and os.system", async () => {
    const result = await scanTraditionalSources([{ path: "ssrf.py", content: loadFixture("ssrf.py") }]);
    expect(ids(result)).toEqual(
      expect.arrayContaining([
        "ssrf-url",
        "insecure-deserialization",
        "open-redirect",
        "command-injection",
      ]),
    );
  });
});

describe("SCA and license", () => {
  it("flags lodash/minimist advisories and AGPL license", async () => {
    const result = await scanTraditionalSources([
      { path: "package.json", content: loadFixture("package.json") },
    ]);
    expect(ids(result)).toContain("sca-known-vulnerable");
    expect(ids(result)).toContain("sca-license-risk");
    expect(result.findings.some((f) => String(f.evidence.cve) === "CVE-2021-23337")).toBe(true);
  });

  it("compares versions using a strict less-than", () => {
    expect(isVersionBelow("4.17.15", "4.17.21")).toBe(true);
    expect(isVersionBelow("4.17.21", "4.17.21")).toBe(false);
    expect(isVersionBelow("5.0.0", "4.17.21")).toBe(false);
  });
});

describe("API / GraphQL", () => {
  it("flags missing auth, IDOR, mass assignment, and missing rate limit", async () => {
    const result = await scanTraditionalSources([], {
      asset: { name: "users-api", type: "api", baseUrl: "https://api.example.com" },
      openApi: loadFixture("openapi.json"),
    });
    expect(ids(result)).toEqual(
      expect.arrayContaining([
        "api-missing-auth",
        "api-idor",
        "api-mass-assignment",
        "api-missing-rate-limit",
      ]),
    );
  });

  it("flags GraphQL introspection and unbounded depth", async () => {
    const result = await scanTraditionalSources([
      { path: "graphql-server.ts", content: loadFixture("graphql-server.ts") },
    ]);
    expect(ids(result)).toContain("graphql-introspection");
    expect(ids(result)).toContain("graphql-unbounded-depth");
  });
});

describe("IaC", () => {
  it("flags Dockerfile root/latest/secret, privileged pods, and public terraform", async () => {
    const result = await scanTraditionalSources([
      { path: "Dockerfile", content: loadFixture("Dockerfile") },
      { path: "pod.yaml", content: loadFixture("pod.yaml") },
      { path: "main.tf", content: loadFixture("main.tf") },
    ]);
    expect(ids(result)).toContain("dockerfile-root");
    expect(ids(result)).toContain("k8s-privileged");
    expect(ids(result)).toContain("terraform-public-exposure");
    expect(ids(result)).toContain("secrets-hardcoded");
    expect(result.attackPaths.some((p) => /privileged/i.test(p.title))).toBe(true);
  });
});

describe("polyglot SAST + extra SCA manifests", () => {
  it("flags Go SSRF, redirect, command injection, and SQL concat", async () => {
    const result = await scanTraditionalSources([
      { path: "vulnerable.go", content: loadFixture("vulnerable.go") },
    ]);
    expect(ids(result)).toEqual(
      expect.arrayContaining(["ssrf-url", "open-redirect", "command-injection", "sql-concat"]),
    );
  });

  it("flags Java exec, deserialization, SQL concat, and redirect", async () => {
    const result = await scanTraditionalSources([
      { path: "Vulnerable.java", content: loadFixture("Vulnerable.java") },
    ]);
    expect(ids(result)).toEqual(
      expect.arrayContaining([
        "command-injection",
        "insecure-deserialization",
        "sql-concat",
        "open-redirect",
      ]),
    );
  });

  it("flags PyYAML and golang.org/x/net from lockfiles", async () => {
    const result = await scanTraditionalSources([
      { path: "requirements.txt", content: loadFixture("requirements.txt") },
      { path: "go.mod", content: loadFixture("go.mod") },
    ]);
    expect(ids(result)).toContain("sca-known-vulnerable");
    expect(result.findings.some((f) => String(f.evidence.cve) === "CVE-2020-14343")).toBe(true);
    expect(result.findings.some((f) => String(f.evidence.cve) === "CVE-2023-39325")).toBe(true);
  });
});

describe("business logic, IAST, cross-domain, adapters", () => {
  it("flags checkout races from user stories plus code", async () => {
    const result = await scanTraditionalSources([{ path: "app.ts", content: loadFixture("app.ts") }], {
      userStories: "As a shopper I can checkout and pay for an order.",
    });
    expect(ids(result)).toContain("business-race-condition");
  });

  it("IAST hooks report SSRF when a parameter flows to an outbound URL", () => {
    const iast = createIastCollector();
    iast.hooks.onHttpParameter("url", "http://169.254.169.254/", "query");
    iast.hooks.onOutboundRequest("http://169.254.169.254/latest/meta-data");
    const findings = iast.finalize();
    expect(findings.some((f) => f.detectorId === "ssrf-url" && f.engines.includes("omnivigil-iast"))).toBe(
      true,
    );
  });

  it("correlates ethers usage with blockchain findings", async () => {
    const result = await scanTraditionalSources(
      [{ path: "web3-bridge.ts", content: loadFixture("web3-bridge.ts") }],
      {
        relatedContracts: [
          { name: "Vault", address: "0x0000000000000000000000000000000000000001", chainId: 1 },
        ],
        relatedBlockchainFindings: [
          { title: "Reentrancy in withdraw", severity: "critical", detectorId: "reentrancy-cei" },
        ],
      },
    );
    expect(ids(result)).toContain("cross-domain-web3-bridge");
    expect(result.attackPaths.some((p) => /cross-domain/i.test(p.title))).toBe(true);
  });

  it("boosts confidence when Semgrep agrees with OmniVigil", () => {
    const loc = sourceLoc("a.ts", 4, 4);
    const a = makeFinding({
      detectorId: "xss-dom",
      location: loc,
      engines: ["omnivigil-sast"],
      confidence: 78,
    });
    const parsed = parseSemgrepJson(
      JSON.stringify({
        results: [
          {
            check_id: "javascript.express.security.audit.xss",
            extra: { message: "XSS" },
            path: "a.ts",
            start: { line: 4 },
          },
        ],
      }),
    );
    const merged = mergeFindings([[a], parsed]);
    expect(merged).toHaveLength(1);
    expect(merged[0]!.engines).toEqual(expect.arrayContaining(["omnivigil-sast", "semgrep"]));
    expect(merged[0]!.confidence).toBeGreaterThanOrEqual(scoreAgreement(78, 2));
  });

  it("never includes exploit payloads", async () => {
    const result = await scanTraditionalSources([{ path: "app.ts", content: loadFixture("app.ts") }]);
    for (const f of result.findings) {
      expect(JSON.stringify(f.evidence)).not.toMatch(/exploit payload/i);
      expect(f.recommendation).not.toMatch(/run this attack/i);
    }
  });

  it("rejects an empty scan", async () => {
    const engine = new TraditionalEngine({ skipExternalTools: true });
    await expect(engine.scan({ asset: { name: "empty", type: "repository" } })).rejects.toThrow(
      /requires sources/,
    );
  });

  it("records a DAST coverage-gap finding instead of attacking a live URL", async () => {
    const engine = new TraditionalEngine({ skipExternalTools: true });
    const result = await engine.scan({
      asset: { name: "live", type: "web_app", baseUrl: "https://example.com" },
    });
    expect(ids(result)).toContain("dast-coverage-gap");
  });
});
