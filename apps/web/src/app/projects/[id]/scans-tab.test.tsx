import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { WORKER_DOWN_BANNER, WorkerDownBanner } from "./scans-tab";

describe("scans tab worker banner", () => {
  it("includes Worker is not running. Scans will stay queued.", () => {
    const html = renderToStaticMarkup(<WorkerDownBanner alive={false} />);
    expect(WORKER_DOWN_BANNER).toBe("Worker is not running. Scans will stay queued.");
    expect(html).toContain("Worker is not running. Scans will stay queued.");
  });
});
