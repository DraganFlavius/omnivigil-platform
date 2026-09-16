import { makeFinding, sourceLoc } from "../findings.js";
import { languageOf } from "../languages.js";
import type { EngineFindingDraft, SourceFile } from "../types.js";

export interface Advisory {
  ecosystem: "npm" | "pypi" | "maven" | "go";
  name: string;
  below: string;
  cve: string;
  ghsa?: string;
  summary: string;
  severity: EngineFindingDraft["severity"];
}

/** High-signal Snyk/GHSA/OSV-style subset used offline. Live OSV can add more. */
export const EMBEDDED_ADVISORIES: readonly Advisory[] = [
  {
    ecosystem: "npm",
    name: "lodash",
    below: "4.17.21",
    cve: "CVE-2021-23337",
    ghsa: "GHSA-35jh-r3h4-6w4x",
    summary: "lodash command injection / prototype pollution family below 4.17.21",
    severity: "high",
  },
  {
    ecosystem: "npm",
    name: "minimist",
    below: "1.2.6",
    cve: "CVE-2021-44906",
    ghsa: "GHSA-xvch-5gv4-984h",
    summary: "minimist prototype pollution below 1.2.6",
    severity: "high",
  },
  {
    ecosystem: "npm",
    name: "axios",
    below: "1.6.0",
    cve: "CVE-2023-45857",
    ghsa: "GHSA-wf5p-g6vw-rhxx",
    summary: "axios CSRF / cookie family below 1.6.0",
    severity: "medium",
  },
  {
    ecosystem: "npm",
    name: "event-stream",
    below: "4.0.0",
    cve: "CVE-2018-16487",
    summary: "event-stream malicious dependency incident (historical)",
    severity: "critical",
  },
  {
    ecosystem: "npm",
    name: "express",
    below: "4.17.3",
    cve: "CVE-2022-24999",
    summary: "qs/express prototype pollution below patched 4.17.3 line",
    severity: "medium",
  },
  {
    ecosystem: "pypi",
    name: "pyyaml",
    below: "5.4",
    cve: "CVE-2020-14343",
    summary: "PyYAML arbitrary load before 5.4",
    severity: "critical",
  },
  {
    ecosystem: "pypi",
    name: "django",
    below: "4.2.8",
    cve: "CVE-2023-46695",
    ghsa: "GHSA-v9cc-f4f4-54vc",
    summary: "Django potential DoS / issue family below 4.2.8",
    severity: "medium",
  },
  {
    ecosystem: "pypi",
    name: "requests",
    below: "2.31.0",
    cve: "CVE-2023-32681",
    summary: "requests proxy leak / issue family below 2.31.0",
    severity: "medium",
  },
  {
    ecosystem: "maven",
    name: "log4j-core",
    below: "2.17.0",
    cve: "CVE-2021-44228",
    summary: "Log4Shell",
    severity: "critical",
  },
  {
    ecosystem: "go",
    name: "golang.org/x/net",
    below: "0.17.0",
    cve: "CVE-2023-39325",
    summary: "x/net HTTP/2 rapid reset class below 0.17.0",
    severity: "high",
  },
];

export function parseVersionParts(raw: string): number[] {
  const cleaned = raw.trim().replace(/^v/, "").split(/[-+]/)[0] ?? "0";
  return cleaned.split(".").map((p) => {
    const n = Number.parseInt(p.replace(/[^\d]/g, ""), 10);
    return Number.isFinite(n) ? n : 0;
  });
}

export function isVersionBelow(current: string, ceiling: string): boolean {
  const a = parseVersionParts(current);
  const b = parseVersionParts(ceiling);
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    const av = a[i] ?? 0;
    const bv = b[i] ?? 0;
    if (av < bv) return true;
    if (av > bv) return false;
  }
  return false;
}

interface LockedDep {
  ecosystem: Advisory["ecosystem"];
  name: string;
  version: string;
  filePath: string;
  line: number;
}

function parseNpm(file: SourceFile): LockedDep[] {
  try {
    const json = JSON.parse(file.content) as {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };
    const all = { ...json.dependencies, ...json.devDependencies };
    return Object.entries(all).map(([name, version], idx) => ({
      ecosystem: "npm" as const,
      name,
      version: version.replace(/^[~^>=<\s]+/, ""),
      filePath: file.path,
      line: idx + 1,
    }));
  } catch {
    return [];
  }
}

function parseRequirements(file: SourceFile): LockedDep[] {
  return file.content.split(/\r?\n/).flatMap((line, idx) => {
    const m = line.match(/^\s*([A-Za-z0-9_.-]+)\s*==\s*([0-9][0-9A-Za-z.+\-]*)/);
    if (!m) return [];
    return [
      {
        ecosystem: "pypi" as const,
        name: m[1]!.toLowerCase(),
        version: m[2]!,
        filePath: file.path,
        line: idx + 1,
      },
    ];
  });
}

function parseGoMod(file: SourceFile): LockedDep[] {
  return file.content.split(/\r?\n/).flatMap((line, idx) => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("module ") || trimmed.startsWith("go ")) {
      return [];
    }
    const m = trimmed.match(/^(?:require\s+)?([A-Za-z0-9./_\-]+)\s+v([0-9][0-9A-Za-z.+\-]*)/);
    if (!m) return [];
    return [
      {
        ecosystem: "go" as const,
        name: m[1]!,
        version: m[2]!,
        filePath: file.path,
        line: idx + 1,
      },
    ];
  });
}

function parsePom(file: SourceFile): LockedDep[] {
  const deps: LockedDep[] = [];
  const re =
    /<artifactId>\s*([^<]+)\s*<\/artifactId>[\s\S]{0,120}<version>\s*([^<]+)\s*<\/version>/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(file.content)) !== null) {
    deps.push({
      ecosystem: "maven",
      name: match[1]!.trim(),
      version: match[2]!.trim(),
      filePath: file.path,
      line: file.content.slice(0, match.index).split(/\n/).length,
    });
  }
  return deps;
}

export function collectDependencies(files: SourceFile[]): LockedDep[] {
  return files.flatMap((file) => {
    const base = file.path.replace(/\\/g, "/").split("/").pop() ?? file.path;
    if (base === "package.json") return parseNpm(file);
    if (base === "requirements.txt") return parseRequirements(file);
    if (base === "go.mod") return parseGoMod(file);
    if (base === "pom.xml") return parsePom(file);
    return [];
  });
}

export function scanAdvisories(files: SourceFile[], extra: Advisory[] = []): EngineFindingDraft[] {
  const deps = collectDependencies(files);
  const db = [...EMBEDDED_ADVISORIES, ...extra];
  const findings: EngineFindingDraft[] = [];
  for (const dep of deps) {
    for (const adv of db) {
      if (adv.ecosystem !== dep.ecosystem) continue;
      if (adv.name.toLowerCase() !== dep.name.toLowerCase()) continue;
      if (!isVersionBelow(dep.version, adv.below)) continue;
      findings.push(
        makeFinding({
          detectorId: "sca-known-vulnerable",
          location: sourceLoc(dep.filePath, dep.line, dep.line),
          engines: ["omnivigil-sca"],
          severity: adv.severity,
          snippet: `${dep.name}@${dep.version}`,
          evidence: {
            cve: adv.cve,
            ghsa: adv.ghsa,
            ecosystem: dep.ecosystem,
            name: dep.name,
            version: dep.version,
            fixedBelow: adv.below,
          },
          description: `${dep.name} ${dep.version} is below ${adv.below} (${adv.cve}): ${adv.summary}.`,
          recommendation: `Upgrade ${dep.name} to ${adv.below} or later. Confirm the advisory against OSV/GHSA for your exact minor line.`,
        }),
      );
    }
  }
  return findings;
}

export function scanManifestPresence(files: SourceFile[]): boolean {
  return files.some((f) => languageOf(f) === "manifest");
}
