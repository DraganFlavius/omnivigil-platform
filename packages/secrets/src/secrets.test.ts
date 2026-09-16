import { describe, expect, it } from "vitest";
import { parseSecretRef, redact } from "./types.js";
import { EnvSecretProvider } from "./env-provider.js";
import { SecretResolver } from "./resolver.js";
import { signAws } from "./aws-provider.js";

describe("secrets", () => {
  it("parses provider-prefixed refs and redacts values", () => {
    expect(parseSecretRef("vault:secret/omnivigil#jwt", "env")).toEqual({
      provider: "vault",
      path: "secret/omnivigil#jwt",
    });
    expect(redact("super-secret-value")).toMatch(/\[redacted\]/);
    expect(redact("super-secret-value")).not.toContain("secret-value");
  });

  it("reads from the environment provider", async () => {
    process.env.OMNIVIGIL_TEST_SECRET = "alpha-token-value";
    const value = await new EnvSecretProvider().get({ provider: "env", path: "OMNIVIGIL_TEST_SECRET" });
    expect(value.value).toBe("alpha-token-value");
  });

  it("resolves env: refs through SecretResolver", async () => {
    process.env.OMNIVIGIL_JWT_SECRET = "x".repeat(40);
    const resolved = await SecretResolver.fromEnv().resolve("env:OMNIVIGIL_JWT_SECRET");
    expect(resolved.value).toHaveLength(40);
  });

  it("produces a deterministic SigV4 signature for a frozen timestamp", () => {
    const headers = signAws({
      method: "POST",
      host: "secretsmanager.us-east-1.amazonaws.com",
      region: "us-east-1",
      service: "secretsmanager",
      amzTarget: "secretsmanager.GetSecretValue",
      body: "{}",
      accessKey: "AKIAIOSFODNN7EXAMPLE",
      secretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
      now: new Date("2020-01-01T00:00:00.000Z"),
    });
    expect(headers.authorization).toContain("AWS4-HMAC-SHA256 Credential=");
    expect(headers.authorization).toMatch(/Signature=[0-9a-f]{64}/);
    expect(headers["x-amz-date"]).toBe("20200101T000000Z");
  });
});
