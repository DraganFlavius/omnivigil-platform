import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { WORKER_DOWN_BANNER, WorkerDownBanner, failedScanErrorLine } from "./scans-tab";

describe("scans tab worker banner", () => {
  it("includes Worker is not running. Scans will stay queued.", () => {
    const html = renderToStaticMarkup(<WorkerDownBanner alive={false} />);
    expect(WORKER_DOWN_BANNER).toBe("Worker is not running. Scans will stay queued.");
    expect(html).toContain("Worker is not running. Scans will stay queued.");
  });
});

describe("scans tab failed row", () => {
  it("renders one red line with errorCode and errorMessage", () => {
    const line = failedScanErrorLine({
      status: "failed",
      errorCode: "scan_child_exit",
      errorMessage: "Engine child exited with a non-zero status.",
    });
    expect(line).toBe("scan_child_exit: Engine child exited with a non-zero status.");
    expect(line.length).toBeLessThanOrEqual(200);
    expect(line).not.toMatch(/secret|password|\/Users\//i);
    expect(failedScanErrorLine({ status: "completed", errorCode: "scan_child_exit", errorMessage: "x" })).toBe(
      "",
    );
  });
});
