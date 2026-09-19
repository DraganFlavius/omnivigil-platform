import { readdirSync, readFileSync } from "node:fs";
import { dirname, extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { fingerprintFromFindingParts } from "@omnivigil/core";
import { scanTraditionalSources } from "./engine.js";
import { loadJsCorpus } from "./test-utils.js";

const ASSET_ID = "00000000-0000-4000-8000-000000000001";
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
      if (extname(name) === ".ts" || extname(name) === ".tsx") out.push(`${family.name}/${name}`);
    }
  }
  return out.sort();
}

function fingerprintOf(finding: { detectorId: string; location: import("@omnivigil/core").FindingLocation }) {
  return fingerprintFromFindingParts({
    detectorId: finding.detectorId,
    location: finding.location,
    assetId: ASSET_ID,
  });
}

describe("traditional corpus recall gate", () => {
  const expected = loadExpected();

  it("expected.json lists every .ts/.tsx in corpus/", () => {
    const listed = expected.cases.map((c) => c.file).sort();
    expect(listed).toEqual(listCorpusSources());
    expect(expected.version).toBe(1);
  });

  it("public-shape fixtures stay required goldens", () => {
    const listed = expected.cases.map((c) => c.file);
    expect(listed).toEqual(
      expect.arrayContaining([
        "public/dom-write.ts",
        "public/react-html.tsx",
        "public/cloud-key.ts",
        "public/shell-exec.ts",
        "public/eval-ident.ts",
      ]),
    );
  });

  for (const gateCase of expected.cases) {
    it(`holds ${gateCase.file}`, async () => {
      const base = gateCase.file.split("/").pop() ?? gateCase.file;
      const result = await scanTraditionalSources([{ path: base, content: loadJsCorpus(gateCase.file) }]);
      for (const row of gateCase.expect) {
        const hits = result.findings.filter((f) => f.detectorId === row.detectorId);
        expect(hits.length, `missing ${row.detectorId} on ${gateCase.file}`).toBeGreaterThan(0);
        if (row.fingerprint) {
          const fps = hits.map((f) => fingerprintOf(f));
          expect(fps, `fingerprint ${row.fingerprint} missing for ${row.detectorId}`).toContain(row.fingerprint);
        }
      }
      const forbidden = result.findings.filter(
        (f) =>
          gateCase.forbid.includes(f.detectorId) && (f.severity === "high" || f.severity === "critical"),
      );
      expect(forbidden).toEqual([]);
    });
  }
});
