import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { canStartScan, OwnershipBadge } from "./assets-tab";

describe("asset ownership badge", () => {
  it("renders unverified, verified, failed, and demo labels", () => {
    expect(renderToStaticMarkup(<OwnershipBadge status="unverified" />)).toContain("unverified");
    expect(renderToStaticMarkup(<OwnershipBadge status="verified" method="github_admin" />)).toContain("verified");
    expect(renderToStaticMarkup(<OwnershipBadge status="failed" />)).toContain("failed");
    expect(renderToStaticMarkup(<OwnershipBadge status="verified" method="demo_flag" />)).toContain(
      "demo — not for production",
    );
  });

  it("disables scan until verified unless the demo flag is on", () => {
    expect(canStartScan({ ownershipStatus: "unverified" }, false)).toBe(false);
    expect(canStartScan({ ownershipStatus: "verified" }, false)).toBe(true);
    expect(canStartScan({ ownershipStatus: "unverified" }, true)).toBe(true);
  });
});
