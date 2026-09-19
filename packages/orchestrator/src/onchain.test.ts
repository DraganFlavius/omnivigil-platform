import { describe, expect, it, vi } from "vitest";
import { AppError } from "@omnivigil/core";
import {
  assertReadOnlyRpcMethod,
  bytecodeChanged,
  ethGetCode,
  pollContract,
  RPC_READ_METHODS,
} from "./onchain.js";

describe("eth_getCode read-only helper", () => {
  it("allowlists only eth_getCode and forbids send methods", () => {
    expect(RPC_READ_METHODS).toEqual(["eth_getCode"]);
    expect(() => assertReadOnlyRpcMethod("eth_getCode")).not.toThrow();
    expect(() => assertReadOnlyRpcMethod("eth_sendRawTransaction")).toThrow(AppError);
    expect(() => assertReadOnlyRpcMethod("eth_sendTransaction")).toThrow(AppError);
    expect(() => assertReadOnlyRpcMethod("eth_call")).toThrow(AppError);
  });

  it("rejects http://127.0.0.1 and 169.254.169.254 before fetch", async () => {
    const fetchImpl = vi.fn();
    await expect(
      ethGetCode({
        rpcUrl: "http://127.0.0.1",
        address: "0x0000000000000000000000000000000000000001",
        fetchImpl: fetchImpl as unknown as typeof fetch,
      }),
    ).rejects.toThrow(AppError);
    await expect(
      ethGetCode({
        rpcUrl: "http://169.254.169.254",
        address: "0x0000000000000000000000000000000000000001",
        fetchImpl: fetchImpl as unknown as typeof fetch,
      }),
    ).rejects.toThrow(AppError);
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("posts eth_getCode only and returns bytecode + hash", async () => {
    const bytecode = "0x6080604052";
    const fetchImpl = vi.fn(async (_url: string, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body)) as { method: string };
      expect(body.method).toBe("eth_getCode");
      return {
        json: async () => ({ result: bytecode }),
      };
    });
    const result = await ethGetCode({
      rpcUrl: "https://rpc.example/eth",
      address: "0x0000000000000000000000000000000000000001",
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });
    expect(result?.bytecode).toBe(bytecode);
    expect(result?.bytecodeHash).toMatch(/^[a-f0-9]{64}$/);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });

  it("pollContract uses getCode and never send methods", async () => {
    const fetchImpl = vi.fn(async (_url: string, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body)) as { method: string };
      expect(body.method).toBe("eth_getCode");
      return { json: async () => ({ result: "0xabcd" }) };
    });
    const snap = await pollContract({
      chainId: 1,
      address: "0x0000000000000000000000000000000000000001",
      rpcUrl: "https://rpc.example/eth",
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });
    expect(snap.detail).toBe("ok");
    expect(snap.bytecodeHash).toMatch(/^[a-f0-9]{64}$/);
  });

  it("bytecodeChanged detects hash drift", () => {
    expect(bytecodeChanged("aa", "bb")).toBe(true);
    expect(bytecodeChanged("aa", "aa")).toBe(false);
    expect(bytecodeChanged(null, "aa")).toBe(false);
  });
});
