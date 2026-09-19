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

  it("rejects non-http schemes and private/link-local SSRF targets", () => {
    expect(() => parseRpcAllowlist("1=file:///etc/passwd")).toThrow();
    expect(() => parseRpcAllowlist("1=http://127.0.0.1")).toThrow();
    expect(() => parseRpcAllowlist("1=http://169.254.169.254")).toThrow();
    expect(() => parseRpcAllowlist("1=https://127.0.0.1")).toThrow();
    expect(() => parseRpcAllowlist("1=https://169.254.169.254")).toThrow();
    expect(() => parseRpcAllowlist("1=https://10.1.2.3/rpc")).toThrow();
    expect(() => parseRpcAllowlist("1=http://rpc.example/eth")).toThrow();
  });

  it("missing chainId yields no URL (no fetch)", () => {
    expect(rpcUrlForChain(999, "1=https://rpc.example/eth")).toBeUndefined();
  });
});
