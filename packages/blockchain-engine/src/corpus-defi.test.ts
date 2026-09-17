import { describe, expect, it } from "vitest";
import { fingerprintFromFindingParts } from "@omnivigil/core";
import { runCustomDetectors } from "./static/index.js";
import { buildCallGraph } from "./protocol/call-graph.js";
import {
  contractAndFunctionNamesFromAst,
  contractsFromStandardJson,
  type SolcStandardJsonOutput,
} from "./solidity/solc-ast.js";
import { compileSolcStandardJson } from "./solidity/solc-compile.js";
import { astFixtureFiles, loadCorpusAst, loadCorpusSource } from "./test-utils.js";
import type { AnalysisContext } from "./types.js";

const ASSET = {
  name: "fixture",
  chainId: 1,
  address: "0x0000000000000000000000000000000000000001" as const,
  vm: "evm" as const,
};

const SPOT_SOLVENCY_FP = "b447762a7882063b915094f5c215eafdab9ba394e1d169fa7baa1964ad887981";
const FIRST_DEPOSIT_FP = "5a0b1b6edfae8a49916b46a9064ecea23f8951e241ca1ab70183c1e9cbdc6737";
const LATEST_ANSWER_FP = "a2c3ddb3332f27f8a726a9c66c38282e7cf2017724f54459648e0b93ba68a391";

const DEFI_IDS = new Set(["oracle-manipulation", "donation-attack"]);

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

function implContract(parsed: { contracts: AnalysisContext["contracts"] }) {
  return parsed.contracts.find((c) => c.kind === "contract");
}

function parseCorpus(jsonName: string) {
  const fixture = loadCorpusAst(jsonName, "defi");
  const files = astFixtureFiles(fixture);
  const version = fixture.compiler?.version ?? fixture.solcVersion;
  const parsed = contractsFromStandardJson(fixture as SolcStandardJsonOutput, files, version);
  const findings = runCustomDetectors(analysisCtx(parsed.contracts, files));
  return { fixture, files, parsed, findings };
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

describe("defi corpus (checked-in solc Standard JSON)", () => {
  it("A spot-solvency.sol emits oracle-manipulation with solc-ast and locked fingerprint", () => {
    const { parsed, findings } = parseCorpus("spot-solvency.json");
    expect(parsed.parser).toBe("solc-ast");
    const hits = findings.filter((f) => f.detectorId === "oracle-manipulation");
    expect(hits.length).toBeGreaterThan(0);
    expect(hits[0]!.evidence.parser).toBe("solc-ast");
    expect(hits[0]!.confidence).toBeGreaterThan(75);
    expect(fingerprintOf(hits[0]!)).toBe(SPOT_SOLVENCY_FP);
  });

  it("B first-deposit-inflate.sol emits donation-attack with solc-ast and locked fingerprint", () => {
    const { parsed, findings } = parseCorpus("first-deposit-inflate.json");
    expect(parsed.parser).toBe("solc-ast");
    const convert = implContract(parsed)?.functions.find((fn) => fn.name === "convertToShares");
    expect(convert?.callNames?.includes("balanceOf") || convert?.externalCalls.some((c) => c.name === "balanceOf")).toBe(
      true,
    );
    const hits = findings.filter((f) => f.detectorId === "donation-attack");
    expect(hits.length).toBeGreaterThan(0);
    expect(hits[0]!.evidence.parser).toBe("solc-ast");
    expect(hits[0]!.confidence).toBeGreaterThan(75);
    const hit = hits.find((f) => f.evidence.functionName === "convertToShares") ?? hits[0]!;
    expect(fingerprintOf(hit)).toBe(FIRST_DEPOSIT_FP);
  });

  it("D latest-answer-raw.sol emits oracle-manipulation with solc-ast and locked fingerprint", () => {
    const { parsed, findings } = parseCorpus("latest-answer-raw.json");
    expect(parsed.parser).toBe("solc-ast");
    const hits = findings.filter((f) => f.detectorId === "oracle-manipulation");
    expect(hits.length).toBeGreaterThan(0);
    expect(hits[0]!.evidence.parser).toBe("solc-ast");
    expect(hits[0]!.confidence).toBeGreaterThan(75);
    expect(fingerprintOf(hits[0]!)).toBe(LATEST_ANSWER_FP);
  });

  it("E twap-fresh.sol emits none of oracle-manipulation/donation-attack at high/critical", () => {
    const { parsed, findings } = parseCorpus("twap-fresh.json");
    expect(parsed.parser).toBe("solc-ast");
    const borrow = implContract(parsed)?.functions.find((fn) => fn.name === "borrow");
    expect(borrow?.usesFreshnessCheck).toBe(true);
    const hits = findings.filter(
      (f) => DEFI_IDS.has(f.detectorId) && (f.severity === "high" || f.severity === "critical"),
    );
    expect(hits).toEqual([]);
  });

  it("F accounted-vault.sol emits none of oracle-manipulation/donation-attack at high/critical", () => {
    const { parsed, findings } = parseCorpus("accounted-vault.json");
    const convert = implContract(parsed)?.functions.find((fn) => fn.name === "convertToShares");
    expect(convert?.name).toBe("convertToShares");
    const hits = findings.filter(
      (f) => DEFI_IDS.has(f.detectorId) && (f.severity === "high" || f.severity === "critical"),
    );
    expect(hits).toEqual([]);
  });

  it("H view-spot-price.sol emits none of oracle-manipulation/donation-attack at high/critical", () => {
    const { parsed, findings } = parseCorpus("view-spot-price.json");
    const spot = implContract(parsed)?.functions.find((fn) => fn.name === "spot");
    expect(spot?.mutability).toBe("view");
    const hits = findings.filter(
      (f) => DEFI_IDS.has(f.detectorId) && (f.severity === "high" || f.severity === "critical"),
    );
    expect(hits).toEqual([]);
  });
});

describe("defi corpus live solc name-shape", () => {
  const files = [
    "spot-solvency.sol",
    "first-deposit-inflate.sol",
    "latest-answer-raw.sol",
    "twap-fresh.sol",
    "accounted-vault.sol",
    "view-spot-price.sol",
  ] as const;

  it("live compile matches checked-in ContractDefinition and function names", async ({ skip }) => {
    const requireLive = process.env.CI === "true" || process.env.CI === "1";
    for (const source of files) {
      const content = loadCorpusSource(source, "defi").replace(/\r\n/g, "\n");
      const compiled = await compileSolcStandardJson({ files: [{ path: source, content }] });
      if (!compiled.available || !compiled.output) {
        if (requireLive) {
          throw new Error(`live solc is required in CI (${compiled.detail ?? "unavailable"})`);
        }
        skip();
        return;
      }
      const live = contractAndFunctionNamesFromAst(compiled.output);
      const checked = contractAndFunctionNamesFromAst(
        loadCorpusAst(source.replace(/\.sol$/, ".json"), "defi") as SolcStandardJsonOutput,
      );
      expect(live.contracts).toEqual(expect.arrayContaining(checked.contracts));
      expect(live.functions).toEqual(expect.arrayContaining(checked.functions));
    }
  });
});
