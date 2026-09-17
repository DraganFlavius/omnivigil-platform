import { describe, expect, it } from "vitest";
import { parseSolidity } from "./solidity/parser.js";
import { loadFixture } from "./test-utils.js";

describe("parseSolidity", () => {
  it("extracts contracts, functions, modifiers, and state variables", () => {
    const parsed = parseSolidity("ReentrancyVulnerable.sol", loadFixture("ReentrancyVulnerable.sol"));
    expect(parsed.contracts).toHaveLength(1);
    const bank = parsed.contracts[0]!;
    expect(bank.name).toBe("VulnerableBank");
    const names = bank.functions.map((fn) => fn.name);
    expect(names).toContain("withdraw");
    expect(names).toContain("deposit");
    const withdraw = bank.functions.find((fn) => fn.name === "withdraw");
    expect(withdraw?.visibility).toBe("external");
    expect(withdraw?.maskedBody).toMatch(/\.call/);
    expect(bank.stateVariables.some((s) => s.name === "balances")).toBe(true);
  });

  it("captures nonReentrant on SafeBank.withdraw", () => {
    const parsed = parseSolidity("ReentrancySafe.sol", loadFixture("ReentrancySafe.sol"));
    const withdraw = parsed.contracts[0]?.functions.find((fn) => fn.name === "withdraw");
    expect(withdraw?.modifiers).toContain("nonReentrant");
  });

  it("does not crash on a nonstandard OpenZeppelin ReentrancyGuard equivalent", () => {
    expect(() =>
      parseSolidity("ReentrancyGuardEquivalent.sol", loadFixture("ReentrancyGuardEquivalent.sol")),
    ).not.toThrow();
    const parsed = parseSolidity(
      "ReentrancyGuardEquivalent.sol",
      loadFixture("ReentrancyGuardEquivalent.sol"),
    );
    const withdraw = parsed.contracts[0]?.functions.find((fn) => fn.name === "withdraw");
    expect(parsed.contracts[0]?.name).toBe("GuardedVault");
    expect(withdraw?.name).toBe("withdraw");
  });
});
