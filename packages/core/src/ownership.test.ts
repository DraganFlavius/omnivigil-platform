import { describe, expect, it } from "vitest";
import { ownershipBindingMessage } from "./ownership.js";

describe("ownershipBindingMessage", () => {
  it("binds tenantId, chainId, and checksummed address", () => {
    expect(
      ownershipBindingMessage("11111111-1111-4111-8111-111111111111", 1, "0xF39FD6E51AAD88F6F4CE6AB8827279CFFFB92266"),
    ).toBe("omnivigil-ownership:11111111-1111-4111-8111-111111111111:1:0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266");
  });
});
