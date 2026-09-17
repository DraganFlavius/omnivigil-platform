import { describe, expect, it } from "vitest";
import { buildFindingWhere } from "./finding-query";

describe("buildFindingWhere", () => {
  it("always scopes to the authenticated tenant", () => {
    expect(buildFindingWhere("tenant-a", {})).toEqual({ tenantId: "tenant-a" });
  });

  it("composes severity, status, confidence, and false-positive filters", () => {
    expect(
      buildFindingWhere("tenant-a", {
        projectId: "proj-1",
        severity: "critical",
        status: "open",
        confidenceMin: 80,
        falsePositiveMax: 80,
      }),
    ).toEqual({
      tenantId: "tenant-a",
      projectId: "proj-1",
      severity: "critical",
      status: "open",
      confidence: { gte: 80 },
      falsePositiveProbability: { lte: 80 },
    });
  });

  it("does not accept a tenant id from the query object", () => {
    const where = buildFindingWhere("tenant-a", {
      projectId: "proj-1",
    });
    expect(where.tenantId).toBe("tenant-a");
    expect(Object.keys(where)).not.toContain("tenantIdFromQuery");
  });
});
