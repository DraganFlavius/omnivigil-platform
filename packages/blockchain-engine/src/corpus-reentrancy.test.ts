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

const CLASSIC_CEI_FP = "4519ceb3235cddadf53ef66c02f190886903f6530c4fcffbd71936dc154b2a6f";
const INHERITED_CEI_FP = "6e43d7f3a8fc40ee5a4aa3a5e79d725505064d412c3f445ac5a522d4d69019df";
const READONLY_FP = "42820860311d61c34761e31797b8e8d715a42873c8ad7f5ecec766e0e34ff149";
const FAKE_GUARD_FP = "daceddfd9d2ec6f089d64d7f26efc86f71866c60f035a92a8b00a25320248f35";

const REENTRANCY_IDS = new Set(["reentrancy-cei", "reentrancy-readonly"]);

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
  const fixture = loadCorpusAst(jsonName);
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

describe("reentrancy corpus (checked-in solc Standard JSON)", () => {
  it("1 classic-cei.sol emits reentrancy-cei with solc-ast and locked fingerprint", () => {
    const { parsed, findings } = parseCorpus("classic-cei.json");
    expect(parsed.parser).toBe("solc-ast");
    const cei = findings.filter((f) => f.detectorId === "reentrancy-cei");
    expect(cei.length).toBeGreaterThan(0);
    expect(cei[0]!.evidence.parser).toBe("solc-ast");
    expect(cei[0]!.confidence).toBeGreaterThan(75);
    expect(fingerprintOf(cei[0]!)).toBe(CLASSIC_CEI_FP);
  });

  it("2 inherited-parent-withdraw.sol emits reentrancy-cei on Child", () => {
    const { parsed, findings } = parseCorpus("inherited-parent-withdraw.json");
    expect(parsed.parser).toBe("solc-ast");
    const child = parsed.contracts.find((c) => c.name === "ChildBank");
    expect(child?.inheritedFunctions.some((fn) => fn.name === "withdraw")).toBe(true);
    const cei = findings.filter((f) => f.detectorId === "reentrancy-cei");
    expect(cei.length).toBeGreaterThan(0);
    expect(
      cei.some((f) => f.evidence.contract === "ChildBank" || f.evidence.inheritedFrom === "ParentBank"),
    ).toBe(true);
    expect(cei[0]!.evidence.parser).toBe("solc-ast");
    const childHit =
      cei.find((f) => f.evidence.contract === "ChildBank") ??
      cei.find((f) => f.evidence.inheritedFrom === "ParentBank") ??
      cei[0]!;
    expect(fingerprintOf(childHit)).toBe(INHERITED_CEI_FP);
  });

  it("3 readonly-view.sol emits reentrancy-readonly (and cei)", () => {
    const { findings } = parseCorpus("readonly-view.json");
    const cei = findings.filter((f) => f.detectorId === "reentrancy-cei");
    const ro = findings.filter((f) => f.detectorId === "reentrancy-readonly");
    expect(cei.length).toBeGreaterThan(0);
    expect(ro.length).toBeGreaterThan(0);
    expect(ro[0]!.evidence.parser).toBe("solc-ast");
    expect(fingerprintOf(ro[0]!)).toBe(READONLY_FP);
  });

  it("4 cross-entry.sol emits reentrancy-cei for the harvest path", () => {
    const { findings } = parseCorpus("cross-entry.json");
    const cei = findings.filter((f) => f.detectorId === "reentrancy-cei");
    expect(cei.length).toBeGreaterThan(0);
    expect(cei[0]!.evidence.parser).toBe("solc-ast");
    expect(cei.some((f) => f.evidence.functionName === "harvest")).toBe(true);
  });

  it("5 fake-guard-name.sol still emits reentrancy-cei (name is not a guard)", () => {
    const { parsed, findings } = parseCorpus("fake-guard-name.json");
    const withdraw = parsed.contracts[0]?.functions.find((fn) => fn.name === "withdraw");
    expect(withdraw?.modifiersResolved.some((m) => m.name === "nonReentrant")).toBe(true);
    expect(withdraw?.modifiersResolved.some((m) => m.hasNonReentrantSemantics)).toBe(false);
    const cei = findings.filter((f) => f.detectorId === "reentrancy-cei");
    expect(cei.length).toBeGreaterThan(0);
    expect(cei[0]!.evidence.parser).toBe("solc-ast");
    expect(fingerprintOf(cei[0]!)).toBe(FAKE_GUARD_FP);
  });

  it("6 oz-guard.sol emits no high/critical reentrancy-cei or reentrancy-readonly", () => {
    const { findings } = parseCorpus("oz-guard.json");
    const hits = findings.filter((f) => REENTRANCY_IDS.has(f.detectorId));
    expect(hits).toEqual([]);
  });

  it("7 cei-correct.sol emits no reentrancy-cei or reentrancy-readonly", () => {
    const { findings } = parseCorpus("cei-correct.json");
    expect(findings.filter((f) => REENTRANCY_IDS.has(f.detectorId))).toEqual([]);
  });

  it("8 view-only.sol emits no reentrancy-cei or reentrancy-readonly", () => {
    const { findings } = parseCorpus("view-only.json");
    expect(findings.filter((f) => REENTRANCY_IDS.has(f.detectorId))).toEqual([]);
  });

  it("9 guarded-child.sol emits no reentrancy-cei or reentrancy-readonly", () => {
    const { parsed, findings } = parseCorpus("guarded-child.json");
    const child = parsed.contracts.find((c) => c.name === "GuardedChild");
    expect(child?.inheritedFunctions.some((fn) => fn.name === "withdraw")).toBe(true);
    expect(findings.filter((f) => REENTRANCY_IDS.has(f.detectorId))).toEqual([]);
  });

  it("10 modifier-with-args.sol does not crash and emits no cei when lock is proven", () => {
    const { parsed, findings } = parseCorpus("modifier-with-args.json");
    const withdraw = parsed.contracts[0]?.functions.find((fn) => fn.name === "withdraw");
    expect(withdraw?.modifiersResolved[0]?.name).toBe("lock");
    expect(withdraw?.modifiersResolved[0]?.hasNonReentrantSemantics).toBe(true);
    expect(findings.filter((f) => REENTRANCY_IDS.has(f.detectorId))).toEqual([]);
  });
});

describe("reentrancy corpus live solc name-shape", () => {
  const files = [
    "classic-cei.sol",
    "inherited-parent-withdraw.sol",
    "readonly-view.sol",
    "cross-entry.sol",
    "fake-guard-name.sol",
    "oz-guard.sol",
    "cei-correct.sol",
    "view-only.sol",
    "guarded-child.sol",
    "modifier-with-args.sol",
  ] as const;

  it("live compile matches checked-in ContractDefinition and function names", async ({ skip }) => {
    const requireLive = process.env.CI === "true" || process.env.CI === "1";
    for (const source of files) {
      const content = loadCorpusSource(source).replace(/\r\n/g, "\n");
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
        loadCorpusAst(source.replace(/\.sol$/, ".json")) as SolcStandardJsonOutput,
      );
      expect(live.contracts).toEqual(expect.arrayContaining(checked.contracts));
      expect(live.functions).toEqual(expect.arrayContaining(checked.functions));
    }
  });
});
