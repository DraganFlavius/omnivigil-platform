import { describe, expect, it } from "vitest";
import {
  parseCheckov,
  parseNucleiJson,
  parseOsvJson,
  parseSarif,
  parseSemgrepJson,
  parseTrivy,
  parseZapAlerts,
} from "./external.js";
import { CODEQL_QUERIES } from "../rules/codeql-queries.js";
import { SEMGREP_CUSTOM_RULES_YAML } from "../rules/semgrep-rules.js";
import { NUCLEI_TEMPLATE_CATALOG } from "../rules/nuclei-templates.js";

describe("adapter parsers", () => {
  it("maps Semgrep OWASP and custom rule ids", () => {
    const findings = parseSemgrepJson(
      JSON.stringify({
        results: [
          {
            check_id: "javascript.express.security.audit.xss",
            extra: { message: "XSS" },
            path: "a.ts",
            start: { line: 4 },
          },
          {
            check_id: "omnivigil.ssrf-url",
            extra: { message: "SSRF" },
            path: "a.ts",
            start: { line: 8 },
          },
        ],
      }),
    );
    expect(findings.map((f) => f.detectorId).sort()).toEqual(["ssrf-url", "xss-dom"]);
    expect(findings[0]!.engines).toContain("semgrep");
  });

  it("maps CodeQL SARIF rules onto catalog detectors", () => {
    const findings = parseSarif(
      JSON.stringify({
        runs: [
          {
            results: [
              {
                ruleId: "omnivigil/js/xss-innerhtml",
                message: { text: "HTML sink" },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: "app.ts" },
                      region: { startLine: 3 },
                    },
                  },
                ],
              },
            ],
          },
        ],
      }),
    );
    expect(findings).toHaveLength(1);
    expect(findings[0]!.detectorId).toBe("xss-dom");
    expect(findings[0]!.engines).toContain("codeql");
  });

  it("parses Trivy, Checkov, OSV, Nuclei, and ZAP JSON", () => {
    expect(
      parseTrivy(
        JSON.stringify({
          Results: [
            {
              Target: "package.json",
              Vulnerabilities: [
                { VulnerabilityID: "CVE-2021-23337", PkgName: "lodash", InstalledVersion: "4.17.15" },
              ],
            },
          ],
        }),
      )[0]!.evidence.cve,
    ).toBe("CVE-2021-23337");

    expect(
      parseCheckov(
        JSON.stringify({
          results: {
            failed_checks: [{ check_id: "CKV_K8S_16", check_name: "privileged", file_path: "pod.yaml", file_line_range: [12] }],
          },
        }),
      )[0]!.detectorId,
    ).toBe("k8s-privileged");

    const osv = parseOsvJson(
      JSON.stringify({
        results: [
          {
            source: { path: "package.json" },
            packages: [
              {
                package: { name: "lodash", version: "4.17.15", ecosystem: "npm" },
                vulnerabilities: [{ id: "GHSA-35jh-r3h4-6w4x", aliases: ["CVE-2021-23337"], summary: "cmdi" }],
              },
            ],
          },
        ],
      }),
    );
    expect(osv[0]!.engines).toContain("osv");
    expect(osv[0]!.evidence.cve).toBe("CVE-2021-23337");

    const nuclei = parseNucleiJson(
      JSON.stringify({
        "template-id": "omnivigil-owasp-ssrf-coverage",
        info: { name: "SSRF coverage" },
        "matched-at": "inventory://example",
      }),
    );
    expect(nuclei[0]!.detectorId).toBe("ssrf-url");
    expect(nuclei[0]!.evidence.executed).toBe(false);

    const zap = parseZapAlerts(
      JSON.stringify({ alerts: [{ alert: "Absence of Anti-CSRF Tokens", pluginId: "10202", risk: "Medium", url: "https://app" }] }),
    );
    expect(zap[0]!.detectorId).toBe("csrf-missing");
    expect(zap[0]!.evidence.passive).toBe(true);
    expect(JSON.stringify(zap[0]!.evidence)).not.toMatch(/payload/i);
  });

  it("ships custom Semgrep, CodeQL, and Nuclei catalogs", () => {
    expect(SEMGREP_CUSTOM_RULES_YAML).toContain("omnivigil.xss-dom");
    expect(SEMGREP_CUSTOM_RULES_YAML).toContain("omnivigil.ssrf-url");
    expect(CODEQL_QUERIES.some((q) => q.id === "omnivigil/js/xss-innerhtml")).toBe(true);
    expect(NUCLEI_TEMPLATE_CATALOG.length).toBeGreaterThanOrEqual(4);
  });
});
