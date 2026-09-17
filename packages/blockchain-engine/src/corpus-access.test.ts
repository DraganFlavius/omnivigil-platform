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

const MISSING_OWNER_FP = "b92cf3250c2d5931d042031aa918fafa1869130c5603e7bb4b5ac3f1e6617358";
const TX_ORIGIN_FP = "118950a59b1df732eea96a500ca2b9a8b690e0cee918a66c16c052eba596a550";
const DELEGATECALL_USER_FP = "5c3dcea8ff064ab79399b98148404afb8397784ee46d751f478154c2169142e8";
const UUPS_UNINIT_FP = "139eddfde4dd743cf6aa4b76ce538b561412788f22b3d99734abe42fd43da057";

const ACCESS_IDS = new Set([
  "access-control-missing",
  "delegatecall-untrusted",
  "upgradeability-uninitialized",
  "tx-origin-auth",
]);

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

function parseCorpus(jsonName: string) {
  const fixture = loadCorpusAst(jsonName, "access");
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

describe("access corpus (checked-in solc Standard JSON)", () => {
  it("1 missing-onlyowner.sol emits access-control-missing with solc-ast and locked fingerprint", () => {
    const { parsed, findings } = parseCorpus("missing-onlyowner.json");
    expect(parsed.parser).toBe("solc-ast");
    const hits = findings.filter((f) => f.detectorId === "access-control-missing");
    expect(hits.length).toBeGreaterThan(0);
    expect(hits[0]!.evidence.parser).toBe("solc-ast");
    expect(hits[0]!.confidence).toBeGreaterThan(75);
    const setOwner = hits.find((f) => f.evidence.functionName === "setOwner") ?? hits[0]!;
    expect(fingerprintOf(setOwner)).toBe(MISSING_OWNER_FP);
  });

  it("2 tx-origin.sol emits tx-origin-auth with solc-ast and locked fingerprint", () => {
    const { parsed, findings } = parseCorpus("tx-origin.json");
    expect(parsed.parser).toBe("solc-ast");
    const hits = findings.filter((f) => f.detectorId === "tx-origin-auth");
    expect(hits.length).toBeGreaterThan(0);
    expect(hits[0]!.evidence.parser).toBe("solc-ast");
    expect(hits[0]!.confidence).toBeGreaterThan(75);
    expect(fingerprintOf(hits[0]!)).toBe(TX_ORIGIN_FP);
  });

  it("3 delegatecall-user.sol emits delegatecall-untrusted with solc-ast and locked fingerprint", () => {
    const { parsed, findings } = parseCorpus("delegatecall-user.json");
    expect(parsed.parser).toBe("solc-ast");
    const hits = findings.filter((f) => f.detectorId === "delegatecall-untrusted");
    expect(hits.length).toBeGreaterThan(0);
    expect(hits[0]!.evidence.parser).toBe("solc-ast");
    expect(hits[0]!.confidence).toBeGreaterThan(75);
    expect(fingerprintOf(hits[0]!)).toBe(DELEGATECALL_USER_FP);
  });

  it("4 uups-uninit.sol emits upgradeability-uninitialized with solc-ast and locked fingerprint", () => {
    const { parsed, findings } = parseCorpus("uups-uninit.json");
    expect(parsed.parser).toBe("solc-ast");
    const hits = findings.filter((f) => f.detectorId === "upgradeability-uninitialized");
    expect(hits.length).toBeGreaterThan(0);
    expect(hits[0]!.evidence.parser).toBe("solc-ast");
    expect(hits[0]!.confidence).toBeGreaterThan(75);
    expect(fingerprintOf(hits[0]!)).toBe(UUPS_UNINIT_FP);
  });

  it("5 oz-ownable.sol emits none of the four ids at high/critical", () => {
    const { parsed, findings } = parseCorpus("oz-ownable.json");
    expect(parsed.parser).toBe("solc-ast");
    const withdraw = parsed.contracts[0]?.functions.find((fn) => fn.name === "withdraw");
    expect(withdraw?.modifiersResolved.some((m) => m.name === "onlyOwner")).toBe(true);
    expect(withdraw?.modifiersResolved.some((m) => m.hasAuthSemantics)).toBe(true);
    const hits = findings.filter(
      (f) => ACCESS_IDS.has(f.detectorId) && (f.severity === "high" || f.severity === "critical"),
    );
    expect(hits).toEqual([]);
  });

  it("6 cei-owner-ok.sol emits none of the four ids at high/critical", () => {
    const { findings } = parseCorpus("cei-owner-ok.json");
    const hits = findings.filter(
      (f) => ACCESS_IDS.has(f.detectorId) && (f.severity === "high" || f.severity === "critical"),
    );
    expect(hits).toEqual([]);
  });

  it("7 delegatecall-immutable.sol emits none of the four ids at high/critical", () => {
    const { parsed, findings } = parseCorpus("delegatecall-immutable.json");
    const fallback = parsed.contracts[0]?.functions.find((fn) => fn.kind === "fallback");
    expect(fallback?.externalCalls.some((c) => c.kind === "delegatecall")).toBe(true);
    const hits = findings.filter(
      (f) => ACCESS_IDS.has(f.detectorId) && (f.severity === "high" || f.severity === "critical"),
    );
    expect(hits).toEqual([]);
  });

  it("8 initialized.sol emits none of the four ids at high/critical", () => {
    const { parsed, findings } = parseCorpus("initialized.json");
    const init = parsed.contracts[0]?.functions.find((fn) => fn.name === "initialize");
    expect(init?.storageWrites.some((w) => w.name === "_initialized")).toBe(true);
    const hits = findings.filter(
      (f) => ACCESS_IDS.has(f.detectorId) && (f.severity === "high" || f.severity === "critical"),
    );
    expect(hits).toEqual([]);
  });
});

describe("access corpus live solc name-shape", () => {
  const files = [
    "missing-onlyowner.sol",
    "tx-origin.sol",
    "delegatecall-user.sol",
    "uups-uninit.sol",
    "oz-ownable.sol",
    "cei-owner-ok.sol",
    "delegatecall-immutable.sol",
    "initialized.sol",
  ] as const;

  it("live compile matches checked-in ContractDefinition and function names", async ({ skip }) => {
    const requireLive = process.env.CI === "true" || process.env.CI === "1";
    for (const source of files) {
      const content = loadCorpusSource(source, "access").replace(/\r\n/g, "\n");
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
        loadCorpusAst(source.replace(/\.sol$/, ".json"), "access") as SolcStandardJsonOutput,
      );
      expect(live.contracts).toEqual(expect.arrayContaining(checked.contracts));
      expect(live.functions).toEqual(expect.arrayContaining(checked.functions));
    }
  });
});
