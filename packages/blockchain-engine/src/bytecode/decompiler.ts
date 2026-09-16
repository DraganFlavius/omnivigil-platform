import type { DecompilerAdapter } from "../types.js";
import { disassemble, toPseudoSource } from "./disasm.js";
import { runTool } from "../adapters/tool-runner.js";

/** Built-in decompiler plus optional Heimdall-rs if installed. */
export const builtinDecompiler: DecompilerAdapter = {
  async decompile(bytecode: string) {
    const heimdall = await runTool("heimdall", ["decompile", bytecode], { timeoutMs: 20_000 });
    const dis = disassemble(bytecode);
    const pseudo = heimdall.available && heimdall.stdout.trim()
      ? heimdall.stdout.slice(0, 20_000)
      : toPseudoSource(dis);
    return {
      available: true,
      pseudoSource: pseudo,
      functions: dis.selectors.map((selector) => ({
        selector,
        ops: dis.instructions.slice(0, 30).map((i) => i.opcode),
      })),
      detail: heimdall.available ? "heimdall" : "omnivigil-disasm",
    };
  },
};
