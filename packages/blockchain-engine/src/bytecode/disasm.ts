export interface Instruction {
  pc: number;
  opcode: string;
  opcodeByte: number;
  pushData?: string;
}

export interface Disassembly {
  bytecode: string;
  instructions: Instruction[];
  selectors: string[];
  hasDelegateCall: boolean;
  hasSelfdestruct: boolean;
  hasCall: boolean;
  hasCreate2: boolean;
  callerChecks: number;
}

const NAMES: Record<number, string> = {
  0x00: "STOP",
  0x01: "ADD",
  0x02: "MUL",
  0x03: "SUB",
  0x04: "DIV",
  0x10: "LT",
  0x11: "GT",
  0x14: "EQ",
  0x15: "ISZERO",
  0x16: "AND",
  0x33: "CALLER",
  0x34: "CALLVALUE",
  0x35: "CALLDATALOAD",
  0x36: "CALLDATASIZE",
  0x39: "CODECOPY",
  0x3b: "EXTCODESIZE",
  0x3d: "RETURNDATASIZE",
  0x50: "POP",
  0x51: "MLOAD",
  0x52: "MSTORE",
  0x54: "SLOAD",
  0x55: "SSTORE",
  0x56: "JUMP",
  0x57: "JUMPI",
  0x5b: "JUMPDEST",
  0xf0: "CREATE",
  0xf1: "CALL",
  0xf2: "CALLCODE",
  0xf4: "DELEGATECALL",
  0xf5: "CREATE2",
  0xfa: "STATICCALL",
  0xfd: "REVERT",
  0xfe: "INVALID",
  0xff: "SELFDESTRUCT",
};

function hexToBytes(hex: string): Uint8Array {
  const h = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  const clean = h.length % 2 === 0 ? h : `0${h}`;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function disassemble(bytecode: string): Disassembly {
  const bytes = hexToBytes(bytecode);
  const instructions: Instruction[] = [];
  const selectors: string[] = [];
  let hasDelegateCall = false;
  let hasSelfdestruct = false;
  let hasCall = false;
  let hasCreate2 = false;
  let callerChecks = 0;

  for (let pc = 0; pc < bytes.length; pc += 1) {
    const op = bytes[pc]!;
    if (op >= 0x60 && op <= 0x7f) {
      const n = op - 0x5f;
      const data = bytes.slice(pc + 1, pc + 1 + n);
      const hex = `0x${[...data].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
      instructions.push({ pc, opcode: `PUSH${n}`, opcodeByte: op, pushData: hex });
      if (n === 4) selectors.push(hex);
      pc += n;
      continue;
    }
    const name = NAMES[op] ?? `OP_${op.toString(16)}`;
    instructions.push({ pc, opcode: name, opcodeByte: op });
    if (name === "DELEGATECALL") hasDelegateCall = true;
    if (name === "SELFDESTRUCT") hasSelfdestruct = true;
    if (name === "CALL" || name === "CALLCODE") hasCall = true;
    if (name === "CREATE2") hasCreate2 = true;
    if (name === "CALLER") callerChecks += 1;
  }

  return {
    bytecode: bytecode.startsWith("0x") ? bytecode : `0x${bytecode}`,
    instructions,
    selectors: [...new Set(selectors)],
    hasDelegateCall,
    hasSelfdestruct,
    hasCall,
    hasCreate2,
    callerChecks,
  };
}

export function toPseudoSource(dis: Disassembly): string {
  const lines = [
    "// OmniVigil bytecode decompilation (Heimdall/Panoramix-style, incomplete)",
    "contract Decompiled {",
  ];
  for (const sel of dis.selectors.slice(0, 24)) {
    lines.push(`  function ${sel}() public {`);
    lines.push(`    // selector ${sel}`);
    lines.push("  }");
  }
  if (dis.hasDelegateCall) lines.push("  // opcode DELEGATECALL present");
  if (dis.hasSelfdestruct) lines.push("  // opcode SELFDESTRUCT present");
  if (dis.hasCall) lines.push("  // opcode CALL present");
  lines.push("}");
  return lines.join("\n");
}
