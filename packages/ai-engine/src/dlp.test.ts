import { describe, expect, it } from "vitest";
import { scrubSources, scrubText, scrubUnknown } from "./dlp.js";

describe("DLP pre-processor", () => {
  it("redacts secrets and PII before any model payload is built", () => {
    const jwt =
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ.signaturexx";
    const text = [
      `Authorization: Bearer ${jwt}`,
      "AKIAIOSFODNN7EXAMPLE",
      "-----BEGIN PRIVATE KEY-----\nMIIBOgIBAAJBAK8=\n-----END PRIVATE KEY-----",
      "owner@example.com",
      "postgres://omnivigil:hunter2secret@localhost:5432/omnivigil",
      "api_key=sk-live-abcdefghijklmnopqrstuvwxyz",
    ].join("\n");
    const result = scrubText(text);
    expect(result.redactions).toBeGreaterThan(0);
    expect(result.text).not.toContain("hunter2secret");
    expect(result.text).not.toContain("AKIAIOSFODNN7EXAMPLE");
    expect(result.text).not.toContain("owner@example.com");
    expect(result.text).not.toContain("BEGIN PRIVATE KEY-----\nMIIB");
    expect(result.text).toMatch(/REDACTED/);
  });

  it("scrubs nested finding evidence and source maps", () => {
    const nested = scrubUnknown({
      evidence: { token: "ghp_abcdefghijklmnopqrstuvwxyz1234" },
      snippet: "contact 555-12-3456",
    }) as { evidence: { token: string }; snippet: string };
    expect(nested.evidence.token).toContain("REDACTED");
    const sources = scrubSources({
      "app.ts": "const key = 'sk-test-abcdefghijklmnopqrstuvwxyz';",
    });
    expect(sources.redactions).toBeGreaterThan(0);
    expect(sources.sources["app.ts"]).not.toContain("sk-test-abcdefghijklmnopqrstuvwxyz");
  });
});
