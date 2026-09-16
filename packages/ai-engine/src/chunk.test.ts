import { describe, expect, it } from "vitest";
import { budgetedContext, chunkSources, estimateTokens } from "./chunk.js";

describe("token-aware chunking", () => {
  it("keeps small files whole and splits oversized files with overlap", () => {
    const small = "export const ok = true;\n";
    const large = Array.from({ length: 400 }, (_, i) => `line-${i} ${"token ".repeat(8)}`).join("\n");
    const chunks = chunkSources({ "small.ts": small, "large.ts": large }, { maxTokens: 80, overlapTokens: 10 });
    expect(chunks.some((c) => c.path === "small.ts" && c.index === 0)).toBe(true);
    const largeChunks = chunks.filter((c) => c.path === "large.ts");
    expect(largeChunks.length).toBeGreaterThan(1);
    expect(largeChunks.every((c) => c.tokens <= 80 + 20)).toBe(true);
  });

  it("budgets concatenated context under the token cap", () => {
    const chunks = chunkSources(
      { a: "alpha\n".repeat(50), b: "bravo\n".repeat(50), c: "charlie\n".repeat(50) },
      { maxTokens: 40 },
    );
    const excerpt = budgetedContext(chunks, 60);
    expect(estimateTokens(excerpt)).toBeLessThanOrEqual(80);
    expect(excerpt).toContain("--- a#");
  });
});
