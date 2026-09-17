import { describe, expect, it } from "vitest";
import { AppError } from "./errors.js";
import {
  canonicalJson,
  looksLikeLiveIngestSecret,
  resolveAuditExportWindow,
  sanitizeAuditMetadata,
} from "./audit-export.js";

describe("audit export window", () => {
  const now = new Date("2026-09-17T12:00:00.000Z");

  it("defaults to the last 30 days", () => {
    const { from, to } = resolveAuditExportWindow(undefined, undefined, now);
    expect(to.toISOString()).toBe(now.toISOString());
    expect(from.toISOString()).toBe("2026-08-18T12:00:00.000Z");
  });

  it("rejects a window longer than 90 days", () => {
    try {
      resolveAuditExportWindow("2026-06-01T00:00:00.000Z", "2026-09-17T00:00:00.000Z", now);
      expect.unreachable();
    } catch (error) {
      expect(error).toBeInstanceOf(AppError);
      expect((error as AppError).code).toBe("unprocessable");
    }
  });
});

describe("canonicalJson", () => {
  it("sorts object keys recursively", () => {
    expect(canonicalJson({ b: 1, a: { d: 2, c: 3 } })).toBe('{"a":{"c":3,"d":2},"b":1}');
  });
});

describe("sanitizeAuditMetadata", () => {
  it("drops secret-named keys and live ovk_ values", () => {
    const cleaned = sanitizeAuditMetadata({
      secret: "whsec_nope",
      token: "jwt",
      pepper: "p".repeat(32),
      signature: "aabb",
      keyPrefix: "ovk_abcdefghij",
      leaked: `ovk_${"a".repeat(40)}`,
    });
    expect(cleaned).toEqual({ keyPrefix: "ovk_abcdefghij" });
    expect(looksLikeLiveIngestSecret(`ovk_${"a".repeat(40)}`)).toBe(true);
    expect(looksLikeLiveIngestSecret("ovk_abcdefghij")).toBe(false);
  });
});
