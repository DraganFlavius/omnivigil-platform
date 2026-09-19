import { describe, expect, it } from "vitest";
import {
  ownershipHostnameFromAsset,
  ownershipTxtName,
  txtRecordsMatchToken,
  verifyOwnershipTxt,
} from "./ownership-dns";

describe("ownership dns", () => {
  it("takes the hostname from the asset baseUrl, not a client fetch target", () => {
    expect(
      ownershipHostnameFromAsset({
        type: "web_app",
        config: { baseUrl: "https://app.example.com/dashboard", environment: "production" },
      }),
    ).toBe("app.example.com");
    expect(ownershipTxtName("app.example.com")).toBe("_omnivigil.app.example.com");
  });

  it("token match → true; mismatch → false (mock resolver, no live DNS)", async () => {
    const token = "ovn_aabbccddeeff00112233445566778899";
    const match = await verifyOwnershipTxt({
      hostname: "app.example.com",
      token,
      resolveTxt: async (hostname) => {
        expect(hostname).toBe("_omnivigil.app.example.com");
        return [[token]];
      },
    });
    const miss = await verifyOwnershipTxt({
      hostname: "app.example.com",
      token,
      resolveTxt: async () => [["ovn_someone_else"]],
    });
    expect(match).toBe(true);
    expect(miss).toBe(false);
    expect(txtRecordsMatchToken([["ovn_split", "token"]], "ovn_splittoken")).toBe(true);
  });
});
