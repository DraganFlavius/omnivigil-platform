import { describe, expect, it } from "vitest";
import { ownershipBindingMessage } from "@omnivigil/core";
import {
  addressesMatch,
  eoaAddressFromPrivateKey,
  keccak256,
  recoverEoaAddress,
  signPersonalMessage,
} from "./eoa-recover";

const ANVIL_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const ANVIL_ADDR = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";

describe("eoa recover", () => {
  it("keccak256 matches Ethereum empty and hello vectors", () => {
    const empty = keccak256(new Uint8Array());
    const hello = keccak256(Buffer.from("hello"));
    expect(Buffer.from(empty).toString("hex")).toBe(
      "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
    );
    expect(Buffer.from(hello).toString("hex")).toBe(
      "1c8aff950685c2ed4bc3174f3472287b56d9517b9c948127319a09a7a36deac8",
    );
  });

  it("recovers the Anvil-0 signer from a personal_sign binding", () => {
    expect(eoaAddressFromPrivateKey(ANVIL_KEY)).toBe(ANVIL_ADDR.toLowerCase());
    const tenantId = "11111111-1111-4111-8111-111111111111";
    const message = ownershipBindingMessage(tenantId, 1, ANVIL_ADDR);
    const signature = signPersonalMessage(message, ANVIL_KEY);
    const recovered = recoverEoaAddress(message, signature);
    expect(addressesMatch(recovered, ANVIL_ADDR)).toBe(true);
  });

  it("does not recover a different address", () => {
    const message = ownershipBindingMessage("11111111-1111-4111-8111-111111111111", 1, ANVIL_ADDR);
    const signature = signPersonalMessage(message, ANVIL_KEY);
    expect(addressesMatch(recoverEoaAddress(message, signature), "0x70997970C51812dc3A010C7d01b50e0d17dc79C8")).toBe(
      false,
    );
  });
});
