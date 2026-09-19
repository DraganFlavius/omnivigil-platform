import { describe, expect, it } from "vitest";
import { fingerprintFromFindingParts } from "@omnivigil/core";
import { scanTraditionalSources } from "../engine.js";
import { loadJsCorpus } from "../test-utils.js";
import { parseJsModule } from "./parse.js";
import { REGEX_PARSER_CONFIDENCE_CAP } from "../confidence.js";

const ASSET_ID = "00000000-0000-4000-8000-000000000001";

const XSS_INNERHTML_FP = "c4ca557ac27b502f4f140a40a91763f722827760829bf34b396a9a20af8e60ff";
const XSS_DNG_FP = "4e66a61e5e1c0b74fdaccc61b2dfc178463eed40319517ff01a93e705fbee94f";
const SECRET_LITERAL_FP = "75b8c9408a15b0789736e6ef1a871582e78ffe7a50a73b8a1075ec9e9f93177e";
const PROC_EXEC_FP = "b7412fcb846141683d1be0aa824e4fb21f03bb2a56ff471e3d57b42d49fd6dc7";
const DOM_WRITE_FP = "e93384e38b4088f39a1218eaf7cceed6e3e218173f82f5319bc75cc2d107ab6e";
const REACT_HTML_FP = "b13d51d5407d459ea5eff10a3505a41abfa4607a6d4bbce8072248ac2b6e2f03";
const CLOUD_KEY_FP = "300868ecbe6c47a888d36612c8800fdb7af028e2de98d7abfca9de2fda05380e";
const SHELL_EXEC_FP = "0e697065a7c68f4f62aa9f613a3f3b65f7c575691b9f5d0dec31c77ab5a28945";
const EVAL_IDENT_FP = "4175dc95676f49d25fcf401f45881d3da5c263a48f32094534db4d6a70251d33";

const CORPUS_IDS = new Set(["xss-dom", "secrets-hardcoded", "command-injection"]);

async function scanCorpus(name: string) {
  return scanTraditionalSources([{ path: name, content: loadJsCorpus(name) }]);
}

function fingerprintOf(finding: { detectorId: string; location: import("@omnivigil/core").FindingLocation }) {
  return fingerprintFromFindingParts({
    detectorId: finding.detectorId,
    location: finding.location,
    assetId: ASSET_ID,
  });
}

describe("js corpus (TypeScript compiler API IR)", () => {
  it("1 xss-innerhtml.ts emits xss-dom with ts-ast and locked fingerprint", async () => {
    const result = await scanCorpus("xss-innerhtml.ts");
    const parsed = parseJsModule({ path: "xss-innerhtml.ts", content: loadJsCorpus("xss-innerhtml.ts") });
    expect(parsed?.parser).toBe("ts-ast");
    const hits = result.findings.filter((f) => f.detectorId === "xss-dom");
    expect(hits.length).toBeGreaterThan(0);
    expect(hits[0]!.evidence.parser).toBe("ts-ast");
    expect(hits[0]!.confidence).toBeGreaterThan(REGEX_PARSER_CONFIDENCE_CAP);
    expect(fingerprintOf(hits[0]!)).toBe(XSS_INNERHTML_FP);
  });

  it("2 xss-dng.ts emits xss-dom with ts-ast and locked fingerprint", async () => {
    const result = await scanCorpus("xss-dng.ts");
    const parsed = parseJsModule({ path: "xss-dng.ts", content: loadJsCorpus("xss-dng.ts") });
    expect(parsed?.parser).toBe("ts-ast");
    expect(parsed?.language).toBe("tsx");
    const hits = result.findings.filter((f) => f.detectorId === "xss-dom");
    expect(hits.length).toBeGreaterThan(0);
    expect(hits[0]!.evidence.parser).toBe("ts-ast");
    expect(hits[0]!.confidence).toBeGreaterThan(REGEX_PARSER_CONFIDENCE_CAP);
    expect(fingerprintOf(hits[0]!)).toBe(XSS_DNG_FP);
  });

  it("3 secret-literal.ts emits secrets-hardcoded with ts-ast and locked fingerprint", async () => {
    const result = await scanCorpus("secret-literal.ts");
    const hits = result.findings.filter((f) => f.detectorId === "secrets-hardcoded");
    expect(hits.length).toBeGreaterThan(0);
    expect(hits[0]!.evidence.parser).toBe("ts-ast");
    expect(hits[0]!.confidence).toBeGreaterThan(REGEX_PARSER_CONFIDENCE_CAP);
    expect(fingerprintOf(hits[0]!)).toBe(SECRET_LITERAL_FP);
  });

  it("4 proc-exec.ts emits command-injection with ts-ast and locked fingerprint", async () => {
    const result = await scanCorpus("proc-exec.ts");
    const hits = result.findings.filter((f) => f.detectorId === "command-injection");
    expect(hits.length).toBeGreaterThan(0);
    expect(hits[0]!.evidence.parser).toBe("ts-ast");
    expect(hits[0]!.confidence).toBeGreaterThan(REGEX_PARSER_CONFIDENCE_CAP);
    expect(fingerprintOf(hits[0]!)).toBe(PROC_EXEC_FP);
  });

  it("5 xss-sanitized.tsx emits no high/critical xss-dom", async () => {
    const result = await scanCorpus("xss-sanitized.tsx");
    const hits = result.findings.filter(
      (f) => f.detectorId === "xss-dom" && (f.severity === "high" || f.severity === "critical"),
    );
    expect(hits).toEqual([]);
  });

  it("6 xss-static.ts emits no high/critical xss-dom", async () => {
    const result = await scanCorpus("xss-static.ts");
    const hits = result.findings.filter(
      (f) => f.detectorId === "xss-dom" && (f.severity === "high" || f.severity === "critical"),
    );
    expect(hits).toEqual([]);
  });

  it("7 env-name.ts emits no high/critical secrets-hardcoded", async () => {
    const result = await scanCorpus("env-name.ts");
    const hits = result.findings.filter(
      (f) => f.detectorId === "secrets-hardcoded" && (f.severity === "high" || f.severity === "critical"),
    );
    expect(hits).toEqual([]);
  });

  it("8 proc-literal.ts emits no high/critical command-injection", async () => {
    const result = await scanCorpus("proc-literal.ts");
    const hits = result.findings.filter(
      (f) => f.detectorId === "command-injection" && (f.severity === "high" || f.severity === "critical"),
    );
    expect(hits).toEqual([]);
  });

  it("corpus files stay on the three existing ids at high/critical", async () => {
    for (const name of ["xss-sanitized.tsx", "xss-static.ts", "env-name.ts", "proc-literal.ts"] as const) {
      const result = await scanCorpus(name);
      const extra = result.findings.filter(
        (f) => CORPUS_IDS.has(f.detectorId) && (f.severity === "high" || f.severity === "critical"),
      );
      expect(extra).toEqual([]);
    }
  });

  it("9 public/dom-write.ts emits xss-dom with locked fingerprint", async () => {
    const result = await scanCorpus("dom-write.ts");
    const hits = result.findings.filter((f) => f.detectorId === "xss-dom");
    expect(hits.length).toBeGreaterThan(0);
    expect(fingerprintOf(hits[0]!)).toBe(DOM_WRITE_FP);
  });

  it("10 public/react-html.tsx emits xss-dom with locked fingerprint", async () => {
    const result = await scanCorpus("react-html.tsx");
    const hits = result.findings.filter((f) => f.detectorId === "xss-dom");
    expect(hits.length).toBeGreaterThan(0);
    expect(fingerprintOf(hits[0]!)).toBe(REACT_HTML_FP);
  });

  it("11 public/cloud-key.ts emits secrets-hardcoded with locked fingerprint", async () => {
    const result = await scanCorpus("cloud-key.ts");
    const hits = result.findings.filter((f) => f.detectorId === "secrets-hardcoded");
    expect(hits.length).toBeGreaterThan(0);
    expect(hits.map((f) => fingerprintOf(f))).toContain(CLOUD_KEY_FP);
  });

  it("12 public/shell-exec.ts emits command-injection with locked fingerprint", async () => {
    const result = await scanCorpus("shell-exec.ts");
    const hits = result.findings.filter((f) => f.detectorId === "command-injection");
    expect(hits.length).toBeGreaterThan(0);
    expect(fingerprintOf(hits[0]!)).toBe(SHELL_EXEC_FP);
  });

  it("13 public/eval-ident.ts emits eval-code-injection with locked fingerprint", async () => {
    const result = await scanCorpus("eval-ident.ts");
    const hits = result.findings.filter((f) => f.detectorId === "eval-code-injection");
    expect(hits.length).toBeGreaterThan(0);
    expect(fingerprintOf(hits[0]!)).toBe(EVAL_IDENT_FP);
  });
});
