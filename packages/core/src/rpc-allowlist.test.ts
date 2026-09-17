import { describe, expect, it } from "vitest";
import { parseRpcAllowlist, rpcUrlForChain } from "./rpc-allowlist.js";

describe("OMNIVIGIL_RPC_ALLOWLIST", () => {
  it("maps chain ids to injected RPC URLs", () => {
    const raw = "1=https://rpc.example/eth,8453=https://rpc.example/base";
    expect(rpcUrlForChain(1, raw)).toBe("https://rpc.example/eth");
    expect(rpcUrlForChain(8453, raw)).toBe("https://rpc.example/base");
    expect(rpcUrlForChain(10, raw)).toBeUndefined();
    expect(parseRpcAllowlist(raw).size).toBe(2);
  });

  it("rejects non-http schemes", () => {
    expect(() => parseRpcAllowlist("1=file:///etc/passwd")).toThrow();
  });
});
