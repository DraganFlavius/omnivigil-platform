import { describe, expect, it } from "vitest";
import {
  decryptSecret,
  encryptSecret,
  generateApiKey,
  generateWebhookSecret,
  hashApiKey,
  hashPassword,
  looksLikeApiKey,
  verifyPassword,
} from "./crypto";

describe("password hashing", () => {
  it("verifies a matching password and rejects a mismatch", async () => {
    const hash = await hashPassword("correct-horse-battery");
    expect(hash.startsWith("scrypt:")).toBe(true);
    expect(await verifyPassword("correct-horse-battery", hash)).toBe(true);
    expect(await verifyPassword("wrong-password", hash)).toBe(false);
  });
});

describe("api keys", () => {
  it("generates prefixed secrets and hashes them deterministically", () => {
    const { raw, prefix } = generateApiKey();
    expect(looksLikeApiKey(raw)).toBe(true);
    expect(raw.startsWith(prefix)).toBe(true);
    const pepper = "pepper-pepper-pepper-pepper-pepper-32";
    expect(hashApiKey(raw, pepper)).toBe(hashApiKey(raw, pepper));
    expect(hashApiKey(raw, pepper)).not.toBe(hashApiKey(raw, "other-pepper-other-pepper-other-32"));
  });
});

describe("webhook secret envelope", () => {
  it("round-trips AES-GCM encryption", () => {
    const pepper = "pepper-pepper-pepper-pepper-pepper-32";
    const { raw, prefix } = generateWebhookSecret();
    expect(raw.startsWith("whsec_")).toBe(true);
    expect(raw.startsWith(prefix)).toBe(true);
    const packed = encryptSecret(raw, pepper);
    expect(decryptSecret(packed, pepper)).toBe(raw);
  });
});
