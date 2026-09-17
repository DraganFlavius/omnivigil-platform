/**
 * EVM address validation without adding a web3 package.
 * Canonical form is lowercase 0x + 40 hex (checksum-equivalent for uniqueness).
 */
const EVM_ADDRESS = /^0x[a-fA-F0-9]{40}$/;

export function isEvmAddress(value: string): boolean {
  return EVM_ADDRESS.test(value);
}

export function checksumAddress(address: string): string {
  const trimmed = address.trim();
  if (!isEvmAddress(trimmed)) {
    throw new Error("invalid evm address");
  }
  return `0x${trimmed.slice(2).toLowerCase()}`;
}
