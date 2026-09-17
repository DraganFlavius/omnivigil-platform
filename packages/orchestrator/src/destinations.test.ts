import { createHmac } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import {
  buildDestinationPayload,
  deliverDestinationWebhook,
  planDestinationEvents,
  redactWebhookFinding,
  signDestinationBody,
  verifyDestinationSignature,
} from "./destinations.js";

const loc = { kind: "source" as const, filePath: "src/app.ts", startLine: 4, endLine: 6 };

describe("destination HMAC", () => {
  it("signs raw JSON and rejects the wrong secret", () => {
    const secret = "whsec_owner_shared_secret";
    const raw = JSON.stringify({ event: "scan.completed" });
    const sig = signDestinationBody(secret, raw);
    expect(sig).toBe(createHmac("sha256", secret).update(raw).digest("hex"));
    expect(verifyDestinationSignature(secret, raw, sig)).toBe(true);
    expect(verifyDestinationSignature("wrong-secret-value!", raw, sig)).toBe(false);
  });
});

describe("destination payload policy", () => {
  it("omits snippets and secret values; secrets-hardcoded is fingerprint-only", () => {
    const secretHit = redactWebhookFinding({
      fingerprint: "aa".repeat(32),
      detectorId: "secrets-hardcoded",
      severity: "high",
      confidence: 90,
      location: loc,
    });
    expect(secretHit).toEqual({
      fingerprint: "aa".repeat(32),
      detectorId: "secrets-hardcoded",
      severity: "high",
      confidence: 90,
    });
    expect(JSON.stringify(secretHit)).not.toContain("snippet");
    expect(JSON.stringify(secretHit)).not.toContain("AKIA");
    const xss = redactWebhookFinding({
      fingerprint: "bb".repeat(32),
      detectorId: "xss-dom",
      severity: "high",
      confidence: 80,
      location: loc,
    });
    expect(xss.location).toEqual(loc);
  });

  it("does not emit finding.regressed for an already-open fingerprint", () => {
    const openAgain = planDestinationEvents({
      newFindings: [],
      regressedFindings: [],
    });
    expect(openAgain.map((row) => row.event)).toEqual(["scan.completed"]);
    expect(openAgain[0]?.findings).toEqual([]);
    const afterFp = planDestinationEvents({
      newFindings: [],
      regressedFindings: [
        {
          fingerprint: "cc".repeat(32),
          detectorId: "xss-dom",
          severity: "high",
          confidence: 80,
          location: loc,
        },
      ],
    });
    expect(afterFp.map((row) => row.event)).toEqual(["scan.completed", "finding.regressed"]);
  });
});

describe("destination delivery", () => {
  const payload = buildDestinationPayload({
    event: "scan.completed",
    tenantId: "11111111-1111-4111-8111-111111111111",
    projectId: "22222222-2222-4222-8222-222222222222",
    scanId: "33333333-3333-4333-8333-333333333333",
    findings: [],
    sarifReportId: "44444444-4444-4444-8444-444444444444",
  });

  it("retries once on 5xx and never on 4xx", async () => {
    const lookup = async () => ["203.0.113.10"];
    const five = vi.fn()
      .mockResolvedValueOnce(new Response("no", { status: 503 }))
      .mockResolvedValueOnce(new Response("ok", { status: 200 }));
    const retried = await deliverDestinationWebhook(
      { url: "https://hooks.example.com/ov", secret: "whsec_owner_shared_secret", payload, timestampSec: 1 },
      five as unknown as typeof fetch,
      lookup,
    );
    expect(retried.delivered).toBe(true);
    expect(retried.attempts).toBe(2);
    expect(five).toHaveBeenCalledTimes(2);

    const four = vi.fn().mockResolvedValue(new Response("no", { status: 400 }));
    const once = await deliverDestinationWebhook(
      { url: "https://hooks.example.com/ov", secret: "whsec_owner_shared_secret", payload, timestampSec: 1 },
      four as unknown as typeof fetch,
      lookup,
    );
    expect(once.delivered).toBe(false);
    expect(once.attempts).toBe(1);
    expect(four).toHaveBeenCalledTimes(1);
    const raw = JSON.stringify(payload);
    const expectedSig = signDestinationBody("whsec_owner_shared_secret", raw);
    const headers = five.mock.calls[0]?.[1]?.headers as Record<string, string>;
    expect(headers["x-omnivigil-signature"]).toBe(expectedSig);
    expect(headers["x-omnivigil-timestamp"]).toBe("1");
  });
});
