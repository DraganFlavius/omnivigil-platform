/**
 * DevSecOps self-scan (dogfood): run OmniVigil engines against this monorepo.
 * Quality gate: unmitigated CRITICAL/HIGH findings in production paths fail the build.
 * Fixture and test paths are excluded from the gate (intentional vulnerable samples).
 */
import { mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { dirname, extname, join, relative } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const SKIP_DIRS = new Set([
  ".git",
  ".github",
  ".cursor",
  ".turbo",
  ".next",
  "node_modules",
  "dist",
  "coverage",
  "sbom",
  "agent-transcripts",
]);
const SOURCE_EXT = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".java", ".sol", ".tf", ".yml", ".yaml", ".json"]);
const MAX_FILES = 80;
const MAX_FILE_BYTES = 200_000;

function posix(p) {
  return p.split("\\").join("/");
}

function isSkippedDir(name) {
  return SKIP_DIRS.has(name) || name.startsWith(".");
}

function isFixtureOrTest(rel) {
  const p = posix(rel);
  return (
    p.includes("/fixtures/") ||
    p.includes("/test/") ||
    /(^|\/)tests\//.test(p) ||
    /\.(test|spec)\.[cm]?[jt]sx?$/.test(p)
  );
}

function walk(dir, acc) {
  for (const name of readdirSync(dir)) {
    if (isSkippedDir(name)) continue;
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) {
      walk(full, acc);
      continue;
    }
    if (st.size > MAX_FILE_BYTES) continue;
    const rel = posix(relative(root, full));
    const ext = extname(name).toLowerCase();
    const base = name.toLowerCase();
    const include =
      SOURCE_EXT.has(ext) ||
      base === "dockerfile" ||
      base === "package.json" ||
      base === "pnpm-lock.yaml";
    if (!include) continue;
    if (rel.startsWith("docs/")) continue;
    acc.push({ rel, full });
  }
}

async function load(pkg) {
  const url = pathToFileURL(join(root, "packages", pkg, "dist", "index.js")).href;
  return import(url);
}

function findingPath(finding) {
  const loc = finding.location ?? {};
  if (typeof loc.filePath === "string") return posix(loc.filePath);
  const evidence = finding.evidence ?? {};
  if (typeof evidence.filePath === "string") return posix(evidence.filePath);
  if (typeof evidence.path === "string") return posix(evidence.path);
  return "";
}

function isAllowlisted(finding, allowlist) {
  const path = findingPath(finding);
  const detectorId = finding.detectorId ?? "";
  return allowlist.some(
    (entry) =>
      (!entry.detectorId || entry.detectorId === detectorId) &&
      (!entry.pathContains || path.includes(entry.pathContains)),
  );
}

function toSarif(findings) {
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "OmniVigil self-scan",
            informationUri: "https://github.com/DraganFlavius/omnivigil-platform",
            rules: [],
          },
        },
        results: findings.map((f) => ({
          ruleId: f.detectorId,
          level: f.severity === "critical" || f.severity === "high" ? "error" : "warning",
          message: { text: `${f.title}: ${f.description}`.slice(0, 2000) },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: findingPath(f) || "unknown" },
                region: {
                  startLine: f.location?.startLine ?? 1,
                  endLine: f.location?.endLine ?? 1,
                },
              },
            },
          ],
          properties: {
            engine: f.engine ?? f.engines?.[0],
            severity: f.severity,
            ethical: "owner-only; no exploit generation",
          },
        })),
      },
    ],
  };
}

const files = [];
walk(root, files);
files.sort((a, b) => a.rel.localeCompare(b.rel));

const production = files.filter((f) => !isFixtureOrTest(f.rel)).slice(0, MAX_FILES);
const solFiles = files.filter((f) => f.rel.endsWith(".sol"));
const productionSol = solFiles.filter((f) => !isFixtureOrTest(f.rel));
const fixtureSol = solFiles.filter((f) => isFixtureOrTest(f.rel)).slice(0, 4);

const { TraditionalEngine } = await load("traditional-engine");
const { BlockchainEngine } = await load("blockchain-engine");

const trad = new TraditionalEngine({ skipExternalTools: true });
const chain = new BlockchainEngine({ skipExternalTools: true });

const tradSources = production
  .filter((f) => !f.rel.endsWith(".sol"))
  .map((f) => ({ path: f.rel, content: readFileSync(f.full, "utf8") }));

const traditional = await trad.scan({
  asset: { name: "omnivigil-monorepo", type: "repository" },
  sources: tradSources,
});

const chainTargets = productionSol;
const fixtureCapability = fixtureSol.slice(0, 1);
const blockchainResults = [];
for (const file of chainTargets) {
  const result = await chain.scan({
    asset: {
      name: file.rel,
      chainId: 1,
      address: "0x0000000000000000000000000000000000000001",
      vm: "evm",
    },
    sources: [{ path: file.rel, content: readFileSync(file.full, "utf8") }],
  });
  blockchainResults.push(result);
}

for (const file of fixtureCapability) {
  await chain.scan({
    asset: {
      name: file.rel,
      chainId: 1,
      address: "0x0000000000000000000000000000000000000001",
      vm: "evm",
    },
    sources: [{ path: file.rel, content: readFileSync(file.full, "utf8") }],
  });
}

const allowlist = JSON.parse(readFileSync(join(root, "scripts", "self-scan-allowlist.json"), "utf8")).entries ?? [];

const allFindings = [
  ...traditional.findings.map((f) => ({ ...f, engine: "traditional" })),
  ...blockchainResults.flatMap((r) => r.findings.map((f) => ({ ...f, engine: "blockchain" }))),
];

const gated = allFindings.filter((f) => {
  if (f.severity !== "critical" && f.severity !== "high") return false;
  const path = findingPath(f);
  if (isFixtureOrTest(path) || isFixtureOrTest(path.replace(/^\/+/, ""))) return false;
  if (isAllowlisted(f, allowlist)) return false;
  return true;
});

const outDir = join(root, "sbom");
mkdirSync(outDir, { recursive: true });
writeFileSync(join(outDir, "self-scan.sarif"), JSON.stringify(toSarif(allFindings), null, 2));
writeFileSync(
  join(outDir, "self-scan.json"),
  JSON.stringify(
    {
      ok: gated.length === 0,
      traditionalFindings: traditional.findings.length,
      blockchainFindings: blockchainResults.reduce((n, r) => n + r.findings.length, 0),
      filesScanned: tradSources.length + chainTargets.length,
      gatedCriticalHigh: gated.map((f) => ({
        detectorId: f.detectorId,
        severity: f.severity,
        path: findingPath(f),
        title: f.title,
      })),
    },
    null,
    2,
  ),
);

const summary = {
  ok: gated.length === 0,
  traditionalFindings: traditional.findings.length,
  blockchainFindings: blockchainResults.reduce((n, r) => n + r.findings.length, 0),
  filesScanned: tradSources.length + chainTargets.length,
  gated: gated.length,
};
console.log(JSON.stringify(summary, null, 2));

if (gated.length > 0) {
  console.error("quality gate failed: unmitigated CRITICAL/HIGH findings in production paths");
  for (const f of gated) {
    console.error(`  [${f.severity}] ${f.detectorId} ${findingPath(f)} — ${f.title}`);
  }
  process.exit(1);
}
