import { describe, expect, it } from "vitest";
import { findingParser, truncFingerprint } from "./operator";

describe("operator presentation", () => {
  it("truncates fingerprints in a mono-friendly form", () => {
    expect(truncFingerprint("abcdefghijklmnop", 12)).toBe("abcdefghijkl…");
  });

  it("never uses evidence.snippet as the parser label", () => {
    expect(
      findingParser({
        engine: "traditional",
        evidence: { parser: "ts-ast", snippet: "const secret = 'x'" },
      }),
    ).toBe("ts-ast");
  });
});
