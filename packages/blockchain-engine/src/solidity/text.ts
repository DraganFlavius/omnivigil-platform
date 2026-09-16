/** Replace comments and string literals with spaces, preserving newlines and indices. */
export function maskCommentsAndStrings(source: string): string {
  const out: string[] = [];
  let i = 0;
  while (i < source.length) {
    const ch = source[i];
    const next = source[i + 1];
    if (ch === "/" && next === "/") {
      out.push(" ");
      out.push(" ");
      i += 2;
      while (i < source.length && source[i] !== "\n") {
        out.push(source[i] === "\r" ? "\r" : " ");
        i += 1;
      }
      continue;
    }
    if (ch === "/" && next === "*") {
      out.push(" ");
      out.push(" ");
      i += 2;
      while (i < source.length) {
        if (source[i] === "*" && source[i + 1] === "/") {
          out.push(" ");
          out.push(" ");
          i += 2;
          break;
        }
        out.push(source[i] === "\n" || source[i] === "\r" ? source[i]! : " ");
        i += 1;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      out.push(" ");
      i += 1;
      while (i < source.length) {
        const cur = source[i]!;
        if (cur === "\\" && i + 1 < source.length) {
          out.push(" ");
          out.push(" ");
          i += 2;
          continue;
        }
        if (cur === quote) {
          out.push(" ");
          i += 1;
          break;
        }
        out.push(cur === "\n" || cur === "\r" ? cur : " ");
        i += 1;
      }
      continue;
    }
    out.push(ch!);
    i += 1;
  }
  return out.join("");
}

export function lineAt(source: string, index: number): number {
  let line = 1;
  const limit = Math.min(index, source.length);
  for (let i = 0; i < limit; i += 1) {
    if (source[i] === "\n") line += 1;
  }
  return line;
}

export function snippet(source: string, startLine: number, endLine: number, max = 1800): string {
  const lines = source.split(/\r?\n/);
  const from = Math.max(0, startLine - 1);
  const to = Math.min(lines.length, Math.max(startLine, endLine));
  return lines.slice(from, to).join("\n").slice(0, max);
}

export function matchBraces(source: string, openIndex: number): number {
  if (source[openIndex] !== "{") return -1;
  let depth = 0;
  for (let i = openIndex; i < source.length; i += 1) {
    const ch = source[i];
    if (ch === "{") depth += 1;
    else if (ch === "}") {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}
