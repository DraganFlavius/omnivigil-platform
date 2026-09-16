import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CATALOG_BY_ID } from "../catalog.js";
import { makeFinding, sourceLoc } from "../findings.js";
import { CHECKOV_POLICY_YAML } from "../rules/checkov-policies.js";
import { CODEQL_QUERIES } from "../rules/codeql-queries.js";
import { NUCLEI_ID_TO_DETECTOR, NUCLEI_TEMPLATE_CATALOG } from "../rules/nuclei-templates.js";
import {
  SEMGREP_CHECK_TO_DETECTOR,
  SEMGREP_CUSTOM_RULES_YAML,
  SEMGREP_OWASP_CONFIG,
} from "../rules/semgrep-rules.js";
import type {
  EngineFindingDraft,
  ExternalToolAdapter,
  TraditionalScanInput,
  ToolRunResult,
} from "../types.js";
import { runTool } from "./tool-runner.js";

async function withTemp(input: TraditionalScanInput, fn: (dir: string) => Promise<ToolRunResult>) {
  const files = input.sources ?? [];
  if (files.length === 0) return { available: false, findings: [], detail: "no-source" };
  const dir = await mkdtemp(join(tmpdir(), "omnivigil-trad-"));
  try {
    for (const file of files) {
      const name = file.path.split(/[/\\]/).pop() ?? "file.txt";
      await writeFile(join(dir, name.replace(/[^\w.\-]+/g, "_")), file.content, "utf8");
    }
    return await fn(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

async function fromEnvFile(
  envKey: string,
  parse: (raw: string) => EngineFindingDraft[],
): Promise<ToolRunResult | null> {
  const path = process.env[envKey];
  if (!path) return null;
  try {
    const raw = await readFile(path, "utf8");
    return { available: true, findings: parse(raw), detail: `${envKey} file` };
  } catch (error) {
    return {
      available: false,
      findings: [],
      detail: `${envKey} unreadable: ${error instanceof Error ? error.message : String(error)}`,
    };
  }
}

function detectorFromCheckId(checkId: string, mapped: Record<string, string>): string | undefined {
  const direct = Object.keys(mapped).find((k) => checkId.includes(k));
  if (direct) return mapped[direct];
  const ov = /omnivigil[./]([a-z0-9-]+)/i.exec(checkId);
  if (ov?.[1] && CATALOG_BY_ID.has(ov[1])) return ov[1];
  return undefined;
}

export function parseSemgrepJson(stdout: string): EngineFindingDraft[] {
  try {
    const parsed = JSON.parse(stdout) as {
      results?: Array<{
        check_id?: string;
        extra?: { message?: string; severity?: string };
        path?: string;
        start?: { line?: number };
      }>;
    };
    return (parsed.results ?? []).flatMap((r) => {
      const detectorId = detectorFromCheckId(r.check_id ?? "", SEMGREP_CHECK_TO_DETECTOR);
      if (!detectorId) return [];
      const line = r.start?.line ?? 1;
      try {
        return [
          makeFinding({
            detectorId,
            location: sourceLoc(r.path ?? "unknown", line, line),
            engines: ["semgrep"],
            description: r.extra?.message ?? r.check_id ?? "Semgrep finding",
            evidence: { checkId: r.check_id },
          }),
        ];
      } catch {
        return [];
      }
    });
  } catch {
    return [];
  }
}

export const semgrepAdapter: ExternalToolAdapter = {
  name: "semgrep",
  run: (input) =>
    withTemp(input, async (dir) => {
      const rulesPath = join(dir, "omnivigil-semgrep.yml");
      await writeFile(rulesPath, SEMGREP_CUSTOM_RULES_YAML, "utf8");
      const args = ["--config", SEMGREP_OWASP_CONFIG, "--config", rulesPath, "--json", "."];
      let result = await runTool("semgrep", args, { cwd: dir, timeoutMs: 90_000 });
      if (
        result.available &&
        !result.stdout.trim().startsWith("{") &&
        /failed to (download|get)|unrecognized|network/i.test(result.stderr)
      ) {
        result = await runTool("semgrep", ["--config", rulesPath, "--json", "."], {
          cwd: dir,
          timeoutMs: 90_000,
        });
      }
      if (!result.available) return { available: false, findings: [], detail: result.detail };
      return { available: true, findings: parseSemgrepJson(result.stdout), rawSummary: "semgrep" };
    }),
};

function mapSarifRule(ruleId: string): string | undefined {
  const lower = ruleId.toLowerCase();
  const fromCatalog = CODEQL_QUERIES.find((q) => lower.includes(q.id.toLowerCase()) || lower.includes(q.detectorId));
  if (fromCatalog) return fromCatalog.detectorId;
  if (lower.includes("xss") || lower.includes("innerhtml")) return "xss-dom";
  if (lower.includes("sql")) return "sql-concat";
  if (lower.includes("ssrf")) return "ssrf-url";
  if (lower.includes("command")) return "command-injection";
  if (lower.includes("redirect")) return "open-redirect";
  if (lower.includes("jwt")) return "jwt-misconfiguration";
  if (lower.includes("csrf")) return "csrf-missing";
  return detectorFromCheckId(ruleId, SEMGREP_CHECK_TO_DETECTOR);
}

export function parseSarif(stdout: string): EngineFindingDraft[] {
  try {
    const parsed = JSON.parse(stdout) as {
      runs?: Array<{
        results?: Array<{
          ruleId?: string;
          message?: { text?: string };
          locations?: Array<{
            physicalLocation?: { artifactLocation?: { uri?: string }; region?: { startLine?: number } };
          }>;
        }>;
      }>;
    };
    const findings: EngineFindingDraft[] = [];
    for (const run of parsed.runs ?? []) {
      for (const r of run.results ?? []) {
        const detectorId = mapSarifRule(r.ruleId ?? "");
        if (!detectorId) continue;
        const uri = r.locations?.[0]?.physicalLocation?.artifactLocation?.uri ?? "unknown";
        const line = r.locations?.[0]?.physicalLocation?.region?.startLine ?? 1;
        findings.push(
          makeFinding({
            detectorId,
            location: sourceLoc(uri, line, line),
            engines: ["codeql"],
            description: r.message?.text ?? r.ruleId ?? "CodeQL finding",
            evidence: { ruleId: r.ruleId },
          }),
        );
      }
    }
    return findings;
  } catch {
    return [];
  }
}

export const codeqlAdapter: ExternalToolAdapter = {
  name: "codeql",
  async run() {
    const fromFile = await fromEnvFile("OMNIVIGIL_CODEQL_SARIF", parseSarif);
    if (fromFile) return fromFile;
    const help = await runTool("codeql", ["--help"], { timeoutMs: 8_000 });
    if (!help.available) return { available: false, findings: [], detail: "not-installed" };
    return {
      available: true,
      findings: [],
      detail: `codeql present; ${CODEQL_QUERIES.length} OmniVigil queries available; supply SARIF via OMNIVIGIL_CODEQL_SARIF`,
    };
  },
};

export function parseTrivy(stdout: string): EngineFindingDraft[] {
  try {
    const parsed = JSON.parse(stdout) as {
      Results?: Array<{
        Target?: string;
        Vulnerabilities?: Array<{
          VulnerabilityID?: string;
          PkgName?: string;
          InstalledVersion?: string;
          Severity?: string;
        }>;
        Misconfigurations?: Array<{ ID?: string; Title?: string; Severity?: string }>;
      }>;
    };
    const findings: EngineFindingDraft[] = [];
    for (const res of parsed.Results ?? []) {
      for (const v of res.Vulnerabilities ?? []) {
        findings.push(
          makeFinding({
            detectorId: "sca-known-vulnerable",
            location: sourceLoc(res.Target ?? "filesystem", 1, 1),
            engines: ["trivy"],
            description: `${v.PkgName}@${v.InstalledVersion} ${v.VulnerabilityID}`,
            evidence: { cve: v.VulnerabilityID, trivySeverity: v.Severity },
          }),
        );
      }
      for (const m of res.Misconfigurations ?? []) {
        const id = (m.ID ?? "").toLowerCase();
        let detectorId = "k8s-privileged";
        if (id.includes("docker")) detectorId = "dockerfile-root";
        if (id.includes("aws") || id.includes("s3") || id.includes("cidr")) detectorId = "terraform-public-exposure";
        findings.push(
          makeFinding({
            detectorId,
            location: sourceLoc(res.Target ?? "iac", 1, 1),
            engines: ["trivy"],
            description: m.Title ?? m.ID ?? "Trivy misconfiguration",
            evidence: { checkId: m.ID },
          }),
        );
      }
    }
    return findings;
  } catch {
    return [];
  }
}

export const trivyAdapter: ExternalToolAdapter = {
  name: "trivy",
  run: (input) =>
    withTemp(input, async (dir) => {
      const result = await runTool("trivy", ["fs", "--format", "json", dir], { cwd: dir, timeoutMs: 90_000 });
      if (!result.available) return { available: false, findings: [], detail: result.detail };
      return { available: true, findings: parseTrivy(result.stdout), rawSummary: "trivy" };
    }),
};

export function parseCheckov(stdout: string): EngineFindingDraft[] {
  try {
    const parsed = JSON.parse(stdout) as {
      results?: {
        failed_checks?: Array<{
          check_id?: string;
          check_name?: string;
          file_path?: string;
          file_line_range?: number[];
        }>;
      };
    };
    return (parsed.results?.failed_checks ?? []).map((c) => {
      const line = c.file_line_range?.[0] ?? 1;
      const id = (c.check_id ?? "").toLowerCase();
      let detectorId = "terraform-public-exposure";
      if (id.includes("docker")) detectorId = "dockerfile-root";
      if (id.includes("k8s") || id.includes("kubernetes")) detectorId = "k8s-privileged";
      return makeFinding({
        detectorId,
        location: sourceLoc(c.file_path ?? "iac", line, line),
        engines: ["checkov"],
        description: c.check_name ?? c.check_id ?? "Checkov failed check",
        evidence: { checkId: c.check_id },
      });
    });
  } catch {
    return [];
  }
}

export const checkovAdapter: ExternalToolAdapter = {
  name: "checkov",
  run: (input) =>
    withTemp(input, async (dir) => {
      await writeFile(join(dir, "omnivigil-checkov.yml"), CHECKOV_POLICY_YAML, "utf8");
      const result = await runTool("checkov", ["-d", dir, "-o", "json", "--external-checks-dir", dir], {
        cwd: dir,
        timeoutMs: 90_000,
      });
      if (!result.available) return { available: false, findings: [], detail: result.detail };
      return { available: true, findings: parseCheckov(result.stdout), rawSummary: "checkov" };
    }),
};

export function parseNucleiJson(stdout: string): EngineFindingDraft[] {
  const chunks: unknown[] = [];
  const trimmed = stdout.trim();
  if (!trimmed) return [];
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (Array.isArray(parsed)) chunks.push(...parsed);
    else chunks.push(parsed);
  } catch {
    for (const line of trimmed.split(/\r?\n/)) {
      try {
        chunks.push(JSON.parse(line) as unknown);
      } catch {
        /* skip */
      }
    }
  }
  return chunks.flatMap((row) => {
    if (!row || typeof row !== "object") return [];
    const rec = row as { "template-id"?: string; templateID?: string; info?: { name?: string }; "matched-at"?: string };
    const templateId = rec["template-id"] ?? rec.templateID ?? "";
    const detectorId =
      NUCLEI_ID_TO_DETECTOR[templateId] ?? detectorFromCheckId(templateId, NUCLEI_ID_TO_DETECTOR) ?? "dast-coverage-gap";
    try {
      return [
        makeFinding({
          detectorId,
          location: sourceLoc(rec["matched-at"] ?? templateId ?? "nuclei", 1, 1),
          engines: ["nuclei"],
          description: rec.info?.name ?? templateId,
          evidence: { templateId, executed: false },
        }),
      ];
    } catch {
      return [];
    }
  });
}

export const nucleiAdapter: ExternalToolAdapter = {
  name: "nuclei",
  async run() {
    const fromFile = await fromEnvFile("OMNIVIGIL_NUCLEI_JSON", parseNucleiJson);
    if (fromFile) return fromFile;
    const help = await runTool("nuclei", ["-version"], { timeoutMs: 8_000 });
    if (!help.available) return { available: false, findings: [], detail: "not-installed" };
    return {
      available: true,
      findings: [],
      detail: `nuclei present; ${NUCLEI_TEMPLATE_CATALOG.length} coverage templates mapped; live execution disabled`,
    };
  },
};

export function parseZapAlerts(stdout: string): EngineFindingDraft[] {
  try {
    const parsed = JSON.parse(stdout) as {
      alerts?: Array<{ alert?: string; pluginId?: string; pluginid?: string; risk?: string; url?: string; uri?: string }>;
      site?: Array<{
        alerts?: Array<{ alert?: string; pluginId?: string; pluginid?: string; risk?: string; url?: string; uri?: string }>;
      }>;
    };
    const alerts = [
      ...(parsed.alerts ?? []),
      ...(parsed.site ?? []).flatMap((s) => s.alerts ?? []),
    ];
    return alerts.flatMap((a) => {
      const name = (a.alert ?? "").toLowerCase();
      let detectorId = "dast-coverage-gap";
      if (/xss|cross-site scripting/.test(name)) detectorId = "xss-dom";
      else if (/sql/.test(name)) detectorId = "sql-concat";
      else if (/ssrf|server.side request/.test(name)) detectorId = "ssrf-url";
      else if (/redirect/.test(name)) detectorId = "open-redirect";
      else if (/csrf/.test(name)) detectorId = "csrf-missing";
      else if (/jwt/.test(name)) detectorId = "jwt-misconfiguration";
      else if (/cookie/.test(name)) detectorId = "insecure-cookie";
      try {
        return [
          makeFinding({
            detectorId,
            location: sourceLoc(a.url ?? a.uri ?? "zap", 1, 1),
            engines: ["zap"],
            description: a.alert ?? "ZAP alert",
            evidence: {
              pluginId: a.pluginId ?? a.pluginid,
              risk: a.risk,
              passive: true,
            },
          }),
        ];
      } catch {
        return [];
      }
    });
  } catch {
    return [];
  }
}

export const zapAdapter: ExternalToolAdapter = {
  name: "zap",
  async run() {
    const fromFile = await fromEnvFile("OMNIVIGIL_ZAP_ALERTS_JSON", parseZapAlerts);
    if (fromFile) return fromFile;
    if (!process.env.ZAP_API_URL) return { available: false, findings: [], detail: "ZAP_API_URL unset" };
    return {
      available: true,
      findings: [],
      detail: "ZAP API configured; only passive alert import is permitted — no active scan payloads",
    };
  },
};

export function parseOsvJson(stdout: string): EngineFindingDraft[] {
  try {
    const parsed = JSON.parse(stdout) as {
      results?: Array<{
        source?: { path?: string };
        packages?: Array<{
          package?: { name?: string; version?: string; ecosystem?: string };
          vulnerabilities?: Array<{ id?: string; summary?: string; aliases?: string[] }>;
        }>;
      }>;
      vulns?: Array<{ id?: string; summary?: string; aliases?: string[] }>;
    };
    const findings: EngineFindingDraft[] = [];
    for (const result of parsed.results ?? []) {
      for (const pkg of result.packages ?? []) {
        for (const vuln of pkg.vulnerabilities ?? []) {
          const cve = vuln.aliases?.find((a) => a.startsWith("CVE-")) ?? vuln.id;
          findings.push(
            makeFinding({
              detectorId: "sca-known-vulnerable",
              location: sourceLoc(result.source?.path ?? "manifest", 1, 1),
              engines: ["osv"],
              description: `${pkg.package?.name}@${pkg.package?.version} ${cve}: ${vuln.summary ?? ""}`.trim(),
              evidence: { cve, ghsa: vuln.id, ecosystem: pkg.package?.ecosystem, name: pkg.package?.name },
            }),
          );
        }
      }
    }
    for (const vuln of parsed.vulns ?? []) {
      const cve = vuln.aliases?.find((a) => a.startsWith("CVE-")) ?? vuln.id;
      findings.push(
        makeFinding({
          detectorId: "sca-known-vulnerable",
          location: sourceLoc("osv", 1, 1),
          engines: ["osv"],
          description: `${cve}: ${vuln.summary ?? ""}`.trim(),
          evidence: { cve, ghsa: vuln.id },
        }),
      );
    }
    return findings;
  } catch {
    return [];
  }
}

export const osvAdapter: ExternalToolAdapter = {
  name: "osv",
  async run() {
    const fromFile = await fromEnvFile("OMNIVIGIL_OSV_JSON", parseOsvJson);
    if (fromFile) return fromFile;
    return { available: false, findings: [], detail: "offline-default; embedded GHSA/OSV/Snyk-style DB already applied" };
  },
};
