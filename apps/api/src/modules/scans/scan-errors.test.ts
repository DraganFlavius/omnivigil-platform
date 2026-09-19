import { describe, expect, it } from "vitest";
import { AppError } from "@omnivigil/core";
import {
  SCAN_ERROR_MESSAGE_MAX,
  assetHasScanSources,
  classifyScanFailure,
  sanitizeOperatorMessage,
  scanNoSourcesError,
} from "./scan-errors";

describe("classifyScanFailure", () => {
  it("maps child non-zero exit to scan_child_exit", () => {
    const error = new AppError("internal", "engine child exited with a non-zero status", {
      scanErrorCode: "scan_child_exit",
      exitCode: 1,
    });
    const result = classifyScanFailure(error);
    expect(result.errorCode).toBe("scan_child_exit");
    expect(result.errorMessage.length).toBeLessThanOrEqual(SCAN_ERROR_MESSAGE_MAX);
    expect(result.errorMessage.toLowerCase()).not.toMatch(/secret|password|eyj|akia|\/users\//i);
  });

  it("maps empty sources AppError to scan_no_sources", () => {
    const result = classifyScanFailure(scanNoSourcesError());
    expect(result.errorCode).toBe("scan_no_sources");
    expect(result.errorMessage).toMatch(/no sources/i);
  });

  it("maps scan_quota AppError to scan_quota", () => {
    const result = classifyScanFailure(new AppError("scan_quota", "scan_quota"));
    expect(result.errorCode).toBe("scan_quota");
  });

  it("maps timeout to scan_timeout", () => {
    const result = classifyScanFailure(
      new AppError("internal", "engine child timed out", { scanErrorCode: "scan_timeout" }),
    );
    expect(result.errorCode).toBe("scan_timeout");
  });

  it("maps invalid child output to scan_invalid_output", () => {
    const result = classifyScanFailure(
      new AppError("unprocessable", "engine child wrote invalid findings JSON", {
        scanErrorCode: "scan_invalid_output",
      }),
    );
    expect(result.errorCode).toBe("scan_invalid_output");
  });

  it("caps messages at 200 and strips secrets / home paths", () => {
    const dirty =
      "boom password=supersecret123 /Users/ops/.aws/credentials AKIAIOSFODNN7EXAMPLE " +
      "x".repeat(300);
    const msg = sanitizeOperatorMessage(dirty);
    expect(msg.length).toBeLessThanOrEqual(200);
    expect(msg).not.toContain("supersecret123");
    expect(msg).not.toContain("/Users/ops");
    expect(msg).not.toContain("AKIAIOSFODNN7EXAMPLE");
    expect(msg).toContain("[redacted]");
    expect(msg).toContain("[path]");
  });

  it("assetHasScanSources detects empty vs present", () => {
    expect(assetHasScanSources({})).toBe(false);
    expect(assetHasScanSources({ sources: {} })).toBe(false);
    expect(assetHasScanSources({ sources: { "a.ts": "x" } })).toBe(true);
    expect(assetHasScanSources({ sources: [{ path: "a.ts", content: "x" }] })).toBe(true);
  });
});
