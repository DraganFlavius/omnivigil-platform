import { makeFinding, sourceLoc } from "../findings.js";
import type { EngineFindingDraft } from "../types.js";

export type IastSource = "query" | "body" | "header" | "cookie";

/**
 * Runtime instrumentation hooks for an IAST agent.
 * Callers report taint; this module never executes attacks.
 */
export function createIastCollector(filePath = "runtime://iast") {
  const params: Array<{ name: string; value: string; source: IastSource }> = [];
  const outbound: string[] = [];
  const html: string[] = [];
  const sql: string[] = [];

  return {
    hooks: {
      onHttpParameter(name: string, value: string, source: IastSource): void {
        params.push({ name, value, source });
      },
      onOutboundRequest(url: string): void {
        outbound.push(url);
      },
      onHtmlRender(chunk: string): void {
        html.push(chunk);
      },
      onSql(statement: string): void {
        sql.push(statement);
      },
    },
    finalize(): EngineFindingDraft[] {
      const findings: EngineFindingDraft[] = [];
      for (const p of params) {
        if (outbound.some((u) => u.includes(p.value) && p.value.length > 3)) {
          findings.push(
            makeFinding({
              detectorId: "ssrf-url",
              location: sourceLoc(filePath, 1, 1),
              engines: ["omnivigil-iast"],
              evidence: { parameter: p.name, source: p.source },
              description: `IAST: request parameter ${p.name} flowed into an outbound URL.`,
            }),
          );
        }
        if (html.some((h) => h.includes(p.value) && /<[^>]+>/.test(h))) {
          findings.push(
            makeFinding({
              detectorId: "xss-dom",
              location: sourceLoc(filePath, 1, 1),
              engines: ["omnivigil-iast"],
              evidence: { parameter: p.name },
              description: `IAST: request parameter ${p.name} was rendered into HTML.`,
            }),
          );
        }
        if (sql.some((s) => s.includes(p.value) && /('|")/.test(s))) {
          findings.push(
            makeFinding({
              detectorId: "sql-concat",
              location: sourceLoc(filePath, 1, 1),
              engines: ["omnivigil-iast"],
              evidence: { parameter: p.name },
              description: `IAST: request parameter ${p.name} was interpolated into SQL.`,
            }),
          );
        }
      }
      return findings;
    },
  };
}
