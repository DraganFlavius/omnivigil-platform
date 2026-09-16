import { describe, expect, it } from "vitest";
import { SYSTEM_PROMPTS } from "./prompts.js";
import { AGENT_NAMES } from "./types.js";

describe("agent contracts", () => {
  it("defines a distinct owner-safe system prompt for every agent", () => {
    for (const name of AGENT_NAMES) {
      expect(SYSTEM_PROMPTS[name].length).toBeGreaterThan(80);
      expect(SYSTEM_PROMPTS[name]).toMatch(/Never generate/i);
      expect(SYSTEM_PROMPTS[name]).toMatch(/JSON only/i);
    }
    expect(SYSTEM_PROMPTS.StaticAnalyst).toMatch(/deduplicator/i);
    expect(SYSTEM_PROMPTS.SemanticReasoner).toMatch(/reachable/i);
    expect(SYSTEM_PROMPTS.AttackerSimulator).toMatch(/AttackPath/i);
    expect(SYSTEM_PROMPTS.BusinessLogicChecker).toMatch(/unified diff/i);
  });
});
