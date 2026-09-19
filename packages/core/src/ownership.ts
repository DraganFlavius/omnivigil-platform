import { checksumAddress } from "./evm-address.js";

/** Canonical EIP-191 message bound to tenant + chain + address. */
export function ownershipBindingMessage(tenantId: string, chainId: number, address: string): string {
  return `omnivigil-ownership:${tenantId}:${chainId}:${checksumAddress(address)}`;
}
