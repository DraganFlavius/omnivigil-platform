import { describe, expect, it } from "vitest";
import { checksumAddress } from "./evm-address.js";
import { contractAssetStableKey } from "./fingerprint.js";
import { createAssetSchema, createTenantSchema, loginSchema } from "./schemas.js";
import { hasPermission } from "./rbac.js";

describe("unique email", () => {
  it("normalizes owner email for a globally unique login identity", () => {
    const parsed = createTenantSchema.parse({
      name: "Acme",
      slug: "acme-security",
      ownerName: "Ada",
      ownerEmail: "Ada@Example.COM",
      ownerPassword: "correct-horse-battery",
    });
    expect(parsed.ownerEmail).toBe("ada@example.com");
  });

  it("lowercases login email so uniqueness is case-insensitive", () => {
    expect(loginSchema.parse({ email: "Ada@Example.COM", password: "secret" }).email).toBe(
      "ada@example.com",
    );
  });
});

describe("unique contract (tenantId, chainId, address)", () => {
  it("checksums mixed-case addresses to one identity key", () => {
    const a = createAssetSchema.parse({
      name: "Vault",
      type: "contract",
      config: { chainId: 1, address: "0x00000000000000000000000000000000000000AA" },
    });
    const b = createAssetSchema.parse({
      name: "Vault copy",
      type: "contract",
      config: { chainId: 1, address: "0x00000000000000000000000000000000000000aa" },
    });
    expect(a.type).toBe("contract");
    expect(b.type).toBe("contract");
    if (a.type !== "contract" || b.type !== "contract") return;
    expect(a.config.address).toBe(b.config.address);
    expect(a.config.address).toBe(checksumAddress("0x00000000000000000000000000000000000000AA"));
    expect(contractAssetStableKey(1, a.config.address)).toBe(contractAssetStableKey(1, b.config.address));
  });

  it("rejects invalid EVM addresses at the API schema boundary", () => {
    const parsed = createAssetSchema.safeParse({
      name: "Vault",
      type: "contract",
      config: { chainId: 1, address: "not-an-address" },
    });
    expect(parsed.success).toBe(false);
  });

  it("keeps the same address on different chains as distinct keys", () => {
    expect(contractAssetStableKey(1, "0x0000000000000000000000000000000000000001")).not.toBe(
      contractAssetStableKey(8453, "0x0000000000000000000000000000000000000001"),
    );
  });
});

describe("analyst API keys", () => {
  it("cannot create or revoke API keys", () => {
    expect(hasPermission("analyst", "apikey:create")).toBe(false);
    expect(hasPermission("analyst", "apikey:revoke")).toBe(false);
    expect(hasPermission("analyst", "finding:ingest")).toBe(false);
    expect(hasPermission("owner", "apikey:create")).toBe(true);
  });
});
