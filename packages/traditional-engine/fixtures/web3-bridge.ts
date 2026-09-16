import { Contract } from "ethers";

export function vault(addr: string, abi: unknown[], signer: unknown) {
  return new Contract(addr, abi, signer);
}
