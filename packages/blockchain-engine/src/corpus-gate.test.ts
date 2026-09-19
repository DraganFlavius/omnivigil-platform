import { readdirSync, readFileSync } from "node:fs";
import { dirname, extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { fingerprintFromFindingParts } from "@omnivigil/core";
import { runCustomDetectors } from "./static/index.js";
import { buildCallGraph } from "./protocol/call-graph.js";
import { contractsFromStandardJson, type SolcStandardJsonOutput } from "./solidity/solc-ast.js";
import { astFixtureFiles, loadCorpusAst, type CorpusFamily } from "./test-utils.js";
import type { AnalysisContext } from "./types.js";

const ASSET = {
  name: "fixture",
  chainId: 1,
  address: "0x0000000000000000000000000000000000000001" as const,
  vm: "evm" as const,
};

const corpusRoot = join(dirname(fileURLToPath(import.meta.url)), "..", "fixtures", "corpus");

interface ExpectRow {
  detectorId: string;
  fingerprint?: string;
}

interface GateCase {
  file: string;
  expect: ExpectRow[];
  forbid: string[];
}

interface ExpectedFile {
  version: number;
  cases: GateCase[];
}

function loadExpected(): ExpectedFile {
  return JSON.parse(readFileSync(join(corpusRoot, "expected.json"), "utf8")) as ExpectedFile;
}

function listCorpusSources(): string[] {
  const out: string[] = [];
  for (const family of readdirSync(corpusRoot, { withFileTypes: true })) {
    if (!family.isDirectory()) continue;
    const dir = join(corpusRoot, family.name);
    for (const name of readdirSync(dir)) {
      if (extname(name) === ".sol") out.push(`${family.name}/${name}`);
    }
  }
  return out.sort();
}

function analysisCtx(contracts: AnalysisContext["contracts"], files: AnalysisContext["files"]): AnalysisContext {
  return {
    input: { asset: ASSET, sources: files },
    files,
    language: "solidity",
    protocol: "unknown",
    contracts,
    callGraph: buildCallGraph(contracts),
  };
}

function parseCase(file: string) {
  const [family, source] = file.split("/") as [CorpusFamily, string];
  const jsonName = source.replace(/\.sol$/, ".json");
  const fixture = loadCorpusAst(jsonName, family);
  const files = astFixtureFiles(fixture);
  const version = fixture.compiler?.version ?? fixture.solcVersion;
  const parsed = contractsFromStandardJson(fixture as SolcStandardJsonOutput, files, version);
  const findings = runCustomDetectors(analysisCtx(parsed.contracts, files));
  return { parsed, findings };
}

function fingerprintOf(finding: { detectorId: string; location: import("@omnivigil/core").FindingLocation }) {
  return fingerprintFromFindingParts({
    detectorId: finding.detectorId,
    location: finding.location,
    assetId: "00000000-0000-4000-8000-000000000001",
    chainId: 1,
    address: ASSET.address,
  });
}

describe("blockchain corpus recall gate", () => {
  const expected = loadExpected();

  it("expected.json lists every .sol in corpus/", () => {
    const listed = expected.cases.map((c) => c.file).sort();
    expect(listed).toEqual(listCorpusSources());
    expect(expected.version).toBe(1);
  });

  it("public-shape fixtures stay required goldens", () => {
    const listed = expected.cases.map((c) => c.file);
    expect(listed).toEqual(
      expect.arrayContaining([
        "public/ether-pot-cei.sol",
        "public/ledger-child-cei.sol",
        "public/open-treasury.sol",
        "public/origin-gate.sol",
        "public/pair-priced-loan.sol",
      ]),
    );
  });

  for (const gateCase of expected.cases) {
    it(`holds ${gateCase.file}`, () => {
      const { parsed, findings } = parseCase(gateCase.file);
      expect(parsed.parser).toBe("solc-ast");
      for (const row of gateCase.expect) {
        const hits = findings.filter((f) => f.detectorId === row.detectorId);
        expect(hits.length, `missing ${row.detectorId} on ${gateCase.file}`).toBeGreaterThan(0);
        if (row.fingerprint) {
          const fps = hits.map((f) => fingerprintOf(f));
          expect(fps, `fingerprint ${row.fingerprint} missing for ${row.detectorId}`).toContain(row.fingerprint);
        }
      }
      const forbidden = findings.filter(
        (f) =>
          gateCase.forbid.includes(f.detectorId) && (f.severity === "high" || f.severity === "critical"),
      );
      expect(forbidden).toEqual([]);
    });
  }
});
