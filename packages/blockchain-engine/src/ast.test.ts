import { describe, expect, it } from "vitest";
import { fingerprintFromFindingParts } from "@omnivigil/core";
import { runCustomDetectors } from "./static/index.js";
import { buildCallGraph } from "./protocol/call-graph.js";
import { contractsFromStandardJson, contractAndFunctionNamesFromAst, type SolcStandardJsonOutput } from "./solidity/solc-ast.js";
import { compileSolcStandardJson } from "./solidity/solc-compile.js";
import { parseSolidity, parseSources } from "./solidity/parser.js";
import { scanSoliditySource } from "./engine.js";
import { astFixtureFiles, loadAstFixture, loadFixture } from "./test-utils.js";
import type { AnalysisContext } from "./types.js";

const ASSET = {
  name: "fixture",
  chainId: 1,
  address: "0x0000000000000000000000000000000000000001" as const,
  vm: "evm" as const,
};

/** Locked once for AST-backed ReentrancyVulnerable.sol / reentrancy-cei. */
const REENTRANCY_VULNERABLE_AST_FINGERPRINT =
  "0149c1616dd3bbfad39f60205ee1a87bfdc64d773ddcdb3801eae587b5c300c0";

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

function parseAstFixture(name: string) {
  const fixture = loadAstFixture(name);
  const files = astFixtureFiles(fixture);
  const version = fixture.compiler?.version ?? fixture.solcVersion;
  const parsed = contractsFromStandardJson(fixture as SolcStandardJsonOutput, files, version);
  return { fixture, files, parsed };
}

describe("solc AST fixtures (no binary)", () => {
  it("checked-in JSON is solc Standard JSON (compiler.version + SourceUnit)", () => {
    for (const name of ["reentrancy-vulnerable.json", "inherited-parent-withdraw.json"]) {
      const fixture = loadAstFixture(name) as SolcStandardJsonOutput;
      expect(fixture.compiler?.version).toMatch(/^0\.8\.24\+commit\.e11b9ed9/);
      const entries = Object.entries(fixture.sources ?? {});
      expect(entries.length).toBeGreaterThan(0);
      for (const [, entry] of entries) {
        expect(entry.ast?.nodeType).toBe("SourceUnit");
      }
    }
  });

  it("detects reentrancy-cei on ReentrancyVulnerable with evidence.parser solc-ast", () => {
    const { files, parsed } = parseAstFixture("reentrancy-vulnerable.json");
    expect(parsed.parser).toBe("solc-ast");
    expect(parsed.astCompileOk).toBe(true);
    const findings = runCustomDetectors(analysisCtx(parsed.contracts, files));
    const cei = findings.filter((f) => f.detectorId === "reentrancy-cei");
    expect(cei.length).toBeGreaterThan(0);
    expect(cei[0]!.evidence.parser).toBe("solc-ast");
    expect(cei[0]!.confidence).toBeGreaterThan(75);
    const fingerprint = fingerprintFromFindingParts({
      detectorId: "reentrancy-cei",
      location: cei[0]!.location,
      assetId: "00000000-0000-4000-8000-000000000001",
      chainId: 1,
      address: ASSET.address,
    });
    expect(fingerprint).toBe(REENTRANCY_VULNERABLE_AST_FINGERPRINT);
  });

  it("detects reentrancy-cei on inherited parent withdraw reachable from child", () => {
    const { files, parsed } = parseAstFixture("inherited-parent-withdraw.json");
    const child = parsed.contracts.find((c) => c.name === "ChildBank");
    expect(child).toBeDefined();
    expect(child!.inheritedFunctions.some((fn) => fn.name === "withdraw")).toBe(true);
    const findings = runCustomDetectors(analysisCtx(parsed.contracts, files));
    const cei = findings.filter((f) => f.detectorId === "reentrancy-cei");
    expect(cei.length).toBeGreaterThan(0);
    expect(cei.some((f) => f.evidence.contract === "ChildBank" || f.evidence.inheritedFrom === "ParentBank")).toBe(
      true,
    );
  });

  it("does not fire reentrancy-cei on OpenZeppelin-style ReentrancyGuard", () => {
    const source = loadFixture("ReentrancyGuardOz.sol");
    const content = source.replace(/\r\n/g, "\n");
    const withdraw = content.indexOf("function withdraw");
    const call = content.indexOf("msg.sender.call");
    const write = content.indexOf("balances[msg.sender] = 0");
    const output: SolcStandardJsonOutput = {
      sources: {
        "ReentrancyGuardOz.sol": {
          ast: {
            nodeType: "SourceUnit",
            id: 1,
            nodes: [
              {
                nodeType: "ContractDefinition",
                id: 1,
                name: "ReentrancyGuard",
                contractKind: "contract",
                abstract: true,
                linearizedBaseContracts: [1],
                nodes: [
                  {
                    nodeType: "VariableDeclaration",
                    name: "_status",
                    stateVariable: true,
                    visibility: "private",
                    typeName: { nodeType: "ElementaryTypeName", name: "uint256" },
                  },
                  {
                    nodeType: "ModifierDefinition",
                    name: "nonReentrant",
                    body: {
                      nodeType: "Block",
                      src: "0:80:0",
                      statements: [
                        {
                          nodeType: "ExpressionStatement",
                          expression: {
                            nodeType: "Assignment",
                            operator: "=",
                            src: "10:16:0",
                            leftHandSide: { nodeType: "Identifier", name: "_status" },
                          },
                        },
                      ],
                    },
                  },
                ],
              },
              {
                nodeType: "ContractDefinition",
                id: 2,
                name: "GuardedBank",
                contractKind: "contract",
                linearizedBaseContracts: [2, 1],
                baseContracts: [{ baseName: { name: "ReentrancyGuard" } }],
                nodes: [
                  {
                    nodeType: "VariableDeclaration",
                    name: "balances",
                    stateVariable: true,
                    visibility: "public",
                    typeName: { nodeType: "Mapping" },
                  },
                  {
                    nodeType: "FunctionDefinition",
                    name: "withdraw",
                    kind: "function",
                    visibility: "external",
                    stateMutability: "nonpayable",
                    src: `${withdraw}:120:0`,
                    modifiers: [
                      {
                        nodeType: "ModifierInvocation",
                        modifierName: { nodeType: "Identifier", name: "nonReentrant" },
                        arguments: [],
                      },
                    ],
                    body: {
                      nodeType: "Block",
                      statements: [
                        {
                          nodeType: "ExpressionStatement",
                          expression: {
                            nodeType: "FunctionCall",
                            src: `${call}:20:0`,
                            expression: {
                              nodeType: "MemberAccess",
                              memberName: "call",
                              expression: { nodeType: "Identifier", name: "sender" },
                            },
                          },
                        },
                        {
                          nodeType: "ExpressionStatement",
                          expression: {
                            nodeType: "Assignment",
                            operator: "=",
                            src: `${write}:24:0`,
                            leftHandSide: {
                              nodeType: "IndexAccess",
                              baseExpression: { nodeType: "Identifier", name: "balances" },
                            },
                          },
                        },
                      ],
                    },
                  },
                ],
              },
            ],
          },
        },
      },
    };
    const files = [{ path: "ReentrancyGuardOz.sol", content }];
    const parsed = contractsFromStandardJson(output, files, "0.8.24-fixture");
    const findings = runCustomDetectors(analysisCtx(parsed.contracts, files));
    expect(findings.some((f) => f.detectorId === "reentrancy-cei")).toBe(false);
  });

  it("does not crash on modifiers with arguments", () => {
    const output: SolcStandardJsonOutput = {
      sources: {
        "Args.sol": {
          ast: {
            nodeType: "SourceUnit",
            nodes: [
              {
                nodeType: "ContractDefinition",
                id: 1,
                name: "GuardedVault",
                contractKind: "contract",
                linearizedBaseContracts: [1],
                nodes: [
                  {
                    nodeType: "FunctionDefinition",
                    name: "withdraw",
                    kind: "function",
                    visibility: "external",
                    modifiers: [
                      {
                        nodeType: "ModifierInvocation",
                        modifierName: { nodeType: "Identifier", name: "noReentry" },
                        arguments: [{ nodeType: "Literal", value: "1" }],
                      },
                    ],
                    body: { nodeType: "Block", statements: [] },
                  },
                ],
              },
            ],
          },
        },
      },
    };
    expect(() =>
      contractsFromStandardJson(output, [{ path: "Args.sol", content: "contract GuardedVault {}" }], "fixture"),
    ).not.toThrow();
    const parsed = contractsFromStandardJson(output, [{ path: "Args.sol", content: "contract GuardedVault {}" }], "fixture");
    const withdraw = parsed.contracts[0]?.functions.find((fn) => fn.name === "withdraw");
    expect(withdraw?.modifiersResolved[0]?.name).toBe("noReentry");
    expect(withdraw?.modifiersResolved[0]?.args).toEqual(["1"]);
  });

  it("skips high-confidence CEI when Yul/assembly cannot be proven", () => {
    const output: SolcStandardJsonOutput = {
      sources: {
        "YulBank.sol": {
          ast: {
            nodeType: "SourceUnit",
            nodes: [
              {
                nodeType: "ContractDefinition",
                id: 1,
                name: "YulBank",
                contractKind: "contract",
                linearizedBaseContracts: [1],
                nodes: [
                  {
                    nodeType: "VariableDeclaration",
                    name: "balances",
                    stateVariable: true,
                    visibility: "public",
                    typeName: { nodeType: "Mapping" },
                  },
                  {
                    nodeType: "FunctionDefinition",
                    name: "withdraw",
                    kind: "function",
                    visibility: "external",
                    body: {
                      nodeType: "Block",
                      statements: [
                        { nodeType: "InlineAssembly", src: "10:40:0" },
                        {
                          nodeType: "ExpressionStatement",
                          expression: {
                            nodeType: "Assignment",
                            operator: "=",
                            src: "80:24:0",
                            leftHandSide: {
                              nodeType: "IndexAccess",
                              baseExpression: { nodeType: "Identifier", name: "balances" },
                            },
                          },
                        },
                      ],
                    },
                  },
                ],
              },
            ],
          },
        },
      },
    };
    const files = [{ path: "YulBank.sol", content: loadFixture("YulAssemblyBank.sol") }];
    const parsed = contractsFromStandardJson(output, files, "fixture");
    const withdraw = parsed.contracts[0]?.functions.find((fn) => fn.name === "withdraw");
    expect(withdraw?.hasUninterpretedAssembly).toBe(true);
    const findings = runCustomDetectors(analysisCtx(parsed.contracts, files));
    const cei = findings.filter((f) => f.detectorId === "reentrancy-cei");
    expect(cei.every((f) => f.confidence <= 75)).toBe(true);
    expect(cei).toHaveLength(0);
  });
});

describe("regex fallback", () => {
  it("still detects ReentrancyVulnerable when solc is skipped", async () => {
    const result = await scanSoliditySource(loadFixture("ReentrancyVulnerable.sol"), "ReentrancyVulnerable.sol");
    const cei = result.findings.find((f) => f.detectorId === "reentrancy-cei");
    expect(cei).toBeDefined();
    expect(cei!.evidence.parser).toBe("regex-fallback");
    expect(cei!.confidence).toBeLessThanOrEqual(75);
    expect(result.metadata.stages.parse?.detail).toMatch(/parser=regex-fallback/);
  });
});

describe("live solc", () => {
  it("matches checked-in ContractDefinition and function names", async ({ skip }) => {
    const requireLive = process.env.CI === "true" || process.env.CI === "1";
    const cases = [
      { source: "ReentrancyVulnerable.sol", fixture: "reentrancy-vulnerable.json" },
      { source: "InheritedParentWithdraw.sol", fixture: "inherited-parent-withdraw.json" },
    ] as const;
    for (const { source, fixture } of cases) {
      const files = [{ path: source, content: loadFixture(source).replace(/\r\n/g, "\n") }];
      const compiled = await compileSolcStandardJson({ files });
      if (!compiled.available || !compiled.output) {
        if (requireLive) {
          throw new Error(`live solc is required in CI (${compiled.detail ?? "unavailable"})`);
        }
        skip();
        return;
      }
      const live = contractAndFunctionNamesFromAst(compiled.output);
      const checked = contractAndFunctionNamesFromAst(loadAstFixture(fixture) as SolcStandardJsonOutput);
      expect(live.contracts).toEqual(expect.arrayContaining(checked.contracts));
      expect(live.functions).toEqual(expect.arrayContaining(checked.functions));
    }
  });
});

describe("regex parser still accepts assembly and modifier-args sources", () => {
  it("does not crash on Yul assembly", () => {
    expect(() => parseSolidity("YulAssemblyBank.sol", loadFixture("YulAssemblyBank.sol"))).not.toThrow();
  });

  it("regex inheritance still attaches parent withdraw onto child", () => {
    const contracts = parseSources([
      { path: "InheritedParentWithdraw.sol", content: loadFixture("InheritedParentWithdraw.sol") },
    ]);
    const child = contracts.find((c) => c.name === "ChildBank");
    expect(child?.inheritedFunctions.some((fn) => fn.name === "withdraw")).toBe(true);
  });
});
