import { describe, expect, it } from "vitest";
import { semanticReasonerOutputSchema, staticAnalystOutputSchema } from "./schemas.js";

describe("structured agent I/O schemas", () => {
  it("rejects confidenceScore outside 0..1", () => {
    const parsed = semanticReasonerOutputSchema.safeParse({
      assessments: [
        {
          key: "k",
          reachable: true,
          confidenceScore: 1.4,
          falsePositive: false,
          reasoning: "too high",
        },
      ],
    });
    expect(parsed.success).toBe(false);
  });

  it("rejects malformed StaticAnalyst drop entries", () => {
    const parsed = staticAnalystOutputSchema.safeParse({
      clusters: [],
      drop: [{ key: "k", reason: "x", category: "not-a-category" }],
    });
    expect(parsed.success).toBe(false);
  });
});
