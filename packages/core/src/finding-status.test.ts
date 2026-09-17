import { describe, expect, it } from "vitest";
import { AppError } from "./errors.js";
import {
  decideFindingStatusTransition,
  FINDING_STATUS_TRANSITIONS,
  findingStatusReasonRequired,
  sanitizeFindingAuditMetadata,
} from "./finding-status.js";

describe("finding status transitions", () => {
  it("allows open to dispose states and treats open → open as a no-op", () => {
    expect(FINDING_STATUS_TRANSITIONS.open).toEqual([
      "open",
      "false_positive",
      "remediated",
      "accepted_risk",
      "suppressed",
    ]);
    expect(decideFindingStatusTransition("open", "open")).toEqual({ kind: "noop" });
    expect(
      decideFindingStatusTransition("open", "false_positive", "noise from fixture"),
    ).toEqual({ kind: "apply", reason: "noise from fixture" });
  });

  it("requires a reason when leaving open and when returning to open", () => {
    expect(findingStatusReasonRequired("open", "false_positive")).toBe(true);
    expect(findingStatusReasonRequired("false_positive", "open")).toBe(true);
    expect(findingStatusReasonRequired("accepted_risk", "remediated")).toBe(false);
    expect(() => decideFindingStatusTransition("open", "suppressed")).toThrow(AppError);
    expect(() => decideFindingStatusTransition("suppressed", "open")).toThrow(AppError);
    expect(decideFindingStatusTransition("accepted_risk", "remediated")).toEqual({
      kind: "apply",
      reason: null,
    });
  });

  it("rejects suppressed → remediated as unprocessable", () => {
    try {
      decideFindingStatusTransition("suppressed", "remediated", "skip");
      expect.unreachable();
    } catch (error) {
      expect(error).toBeInstanceOf(AppError);
      expect((error as AppError).code).toBe("unprocessable");
      expect((error as AppError).httpStatus).toBe(422);
    }
  });

  it("strips source snippets from audit metadata", () => {
    expect(
      sanitizeFindingAuditMetadata({
        from: "open",
        to: "false_positive",
        reason: "test fixture",
        snippet: "AKIAIOSFODNN7EXAMPLE",
        sourceSnippet: "const key = 'secret'",
      }),
    ).toEqual({ from: "open", to: "false_positive", reason: "test fixture" });
  });
});
