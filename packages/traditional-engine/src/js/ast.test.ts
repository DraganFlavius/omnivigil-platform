import { describe, expect, it } from "vitest";
import { fingerprintFromFindingParts } from "@omnivigil/core";
import { scanTraditionalSources } from "../engine.js";
import { loadFixture } from "../test-utils.js";
import { walkTypeScript } from "../sast/typescript-walker.js";
import { parseJsModule } from "./parse.js";
import { REGEX_PARSER_CONFIDENCE_CAP } from "../confidence.js";

const ASSET_ID = "00000000-0000-4000-8000-000000000001";

/** Locked once for AST-backed app.ts / xss-dom (innerHTML assignment). */
const XSS_DOM_APP_TS_FINGERPRINT =
  "499b5f9b1de7fc4d799b4edea3c9b02e17bf085acd5752f564b10c20e0884dc7";

describe("TypeScript compiler API IR", () => {
  it("flags xss-dom on the app.ts fixture with evidence.parser ts-ast and a locked fingerprint", async () => {
    const result = await scanTraditionalSources([{ path: "app.ts", content: loadFixture("app.ts") }]);
    const xss = result.findings.filter((f) => f.detectorId === "xss-dom");
    expect(xss.length).toBeGreaterThan(0);
    expect(xss.every((f) => f.evidence.parser === "ts-ast")).toBe(true);
    const inner = xss.find((f) => String(f.evidence.snippet ?? f.description).includes("innerHTML"));
    expect(inner).toBeDefined();
    expect(inner!.confidence).toBeGreaterThan(REGEX_PARSER_CONFIDENCE_CAP);
    const fingerprint = fingerprintFromFindingParts({
      detectorId: "xss-dom",
      location: inner!.location,
      assetId: ASSET_ID,
    });
    expect(fingerprint).toBe(XSS_DOM_APP_TS_FINGERPRINT);
  });

  it("does not emit critical xss-dom for sanitize() or static HTML", () => {
    const sanitized = walkTypeScript({
      path: "Safe.tsx",
      content: `
export function Safe({ html }: { html: string }) {
  return <div dangerouslySetInnerHTML={{ __html: sanitize(html) }} />;
}
export function Static() {
  return <div dangerouslySetInnerHTML={{ __html: "<p>ok</p>" }} />;
}
function sanitize(s: string) { return s; }
`,
    });
    const xss = sanitized.filter((h) => h.detectorId === "xss-dom");
    expect(xss).toHaveLength(0);
  });

  it("does not crash on TSX generics and satisfies", () => {
    expect(() =>
      parseJsModule({
        path: "Generics.tsx",
        content: `
const Comp = <T extends string>(props: { html: T }) => {
  const boxed = { a: 1 } satisfies { a: number };
  return <section data-n={boxed.a}>{props.html}</section>;
};
export function render<T extends { x: number }>(row: T) {
  return <Comp html={"ok" as const} />;
}
`,
      }),
    ).not.toThrow();
    const parsed = parseJsModule({
      path: "Generics.tsx",
      content: `const Comp = <T extends string>(p: { html: T }) => <span>{p.html}</span>;`,
    });
    expect(parsed?.parser).toBe("ts-ast");
    expect(parsed?.language).toBe("tsx");
  });

  it("regex fallback still flags app.ts sinks with parser regex-fallback and confidence <= 75", async () => {
    const result = await scanTraditionalSources(
      [{ path: "app.ts", content: loadFixture("app.ts") }],
      undefined,
      { skipTsAst: true },
    );
    const ids = [...new Set(result.findings.map((f) => f.detectorId))];
    expect(ids).toEqual(
      expect.arrayContaining([
        "xss-dom",
        "ssrf-url",
        "open-redirect",
        "jwt-misconfiguration",
        "command-injection",
        "business-privilege-escalation",
      ]),
    );
    const xss = result.findings.find((f) => f.detectorId === "xss-dom")!;
    expect(xss.evidence.parser).toBe("regex-fallback");
    expect(xss.confidence).toBeLessThanOrEqual(REGEX_PARSER_CONFIDENCE_CAP);
  });

  it("flags proven innerHTML aliases and quoted keys, and skips unproven computed keys", () => {
    const proven = walkTypeScript({
      path: "alias.ts",
      content: `
const h = "innerHTML";
el[h] = user;
el["innerHTML"] = user;
`,
    });
    expect(proven.filter((h) => h.detectorId === "xss-dom").length).toBeGreaterThan(0);
    expect(proven.filter((h) => h.detectorId === "xss-dom").every((h) => h.parser === "ts-ast")).toBe(true);

    const unproven = walkTypeScript({
      path: "unknown.ts",
      content: `
el[unknownKey] = user;
`,
    });
    expect(unproven.filter((h) => h.detectorId === "xss-dom")).toHaveLength(0);
  });

  it("flags child_process.exec via the existing command-injection id", () => {
    const hits = walkTypeScript({
      path: "cp.ts",
      content: `
const { exec, execSync } = require("child_process");
exec("echo " + req.query.cmd);
execSync(req.body.bin);
`,
    });
    expect(hits.some((h) => h.detectorId === "command-injection")).toBe(true);
    expect(hits.filter((h) => h.detectorId === "command-injection").every((h) => h.parser === "ts-ast")).toBe(true);
  });
});
