import { describe, expect, it } from "vitest";
import { confidenceFromScore, confidenceScoreFrom, readConfidenceScore } from "./confidence.js";

describe("confidenceScoreFrom", () => {
  it("maps integer 0–100 onto a 0–1 score", () => {
    expect(confidenceScoreFrom(0)).toBe(0);
    expect(confidenceScoreFrom(80)).toBe(0.8);
    expect(confidenceScoreFrom(100)).toBe(1);
  });

  it("clamps out-of-range values", () => {
    expect(confidenceScoreFrom(-4)).toBe(0);
    expect(confidenceScoreFrom(140)).toBe(1);
  });
});

describe("readConfidenceScore", () => {
  it("prefers evidence.confidenceScore when present", () => {
    expect(readConfidenceScore(40, { confidenceScore: 0.91 })).toBe(0.91);
  });

  it("falls back to confidence/100", () => {
    expect(readConfidenceScore(73)).toBe(0.73);
  });
});

describe("confidenceFromScore", () => {
  it("round-trips unit scores to percents", () => {
    expect(confidenceFromScore(0.805)).toBe(81);
  });
});
