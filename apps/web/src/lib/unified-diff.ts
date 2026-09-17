export type DiffLineKind = "header" | "hunk" | "add" | "del" | "context";

export interface DiffLine {
  kind: DiffLineKind;
  text: string;
  oldLine?: number;
  newLine?: number;
}

export function looksLikeUnifiedDiff(patch: string): boolean {
  return /^diff --git /m.test(patch) || /^--- /m.test(patch) || /^@@ /m.test(patch);
}

export function parseUnifiedDiff(patch: string): DiffLine[] {
  const normalized = patch.replace(/\r\n/g, "\n");
  const lines = normalized.split("\n");
  if (!looksLikeUnifiedDiff(normalized)) {
    return lines
      .filter((line, index) => line.length > 0 || index < lines.length - 1)
      .map((text, index) => ({ kind: "add" as const, text, newLine: index + 1 }));
  }
  const out: DiffLine[] = [];
  let oldLine = 0;
  let newLine = 0;
  for (const line of lines) {
    if (line.startsWith("@@")) {
      const match = /@@ -(\d+)(?:,\d+)? \+(\d+)/.exec(line);
      if (match) {
        oldLine = Number(match[1]);
        newLine = Number(match[2]);
      }
      out.push({ kind: "hunk", text: line });
      continue;
    }
    if (
      line.startsWith("+++") ||
      line.startsWith("---") ||
      line.startsWith("diff ") ||
      line.startsWith("index ")
    ) {
      out.push({ kind: "header", text: line });
      continue;
    }
    if (line.startsWith("+")) {
      out.push({ kind: "add", text: line.slice(1), newLine });
      newLine += 1;
      continue;
    }
    if (line.startsWith("-")) {
      out.push({ kind: "del", text: line.slice(1), oldLine });
      oldLine += 1;
      continue;
    }
    if (line.startsWith("\\")) {
      out.push({ kind: "context", text: line });
      continue;
    }
    out.push({
      kind: "context",
      text: line.startsWith(" ") ? line.slice(1) : line,
      oldLine,
      newLine,
    });
    oldLine += 1;
    newLine += 1;
  }
  return out;
}
