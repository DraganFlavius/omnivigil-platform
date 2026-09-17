export function ownerActionSteps(action: string): string[] {
  const trimmed = action.trim();
  if (!trimmed) return [];
  const byLine = trimmed
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  const source = byLine.length > 1 ? byLine : splitInlineSteps(trimmed);
  return source.map((line) => line.replace(/^\s*(?:\d+[.)]|[-*•])\s+/, "").trim()).filter(Boolean);
}

function splitInlineSteps(text: string): string[] {
  const numbered = text.split(/\s+(?=\d+[.)]\s+)/).map((part) => part.trim()).filter(Boolean);
  if (numbered.length > 1) return numbered;
  const sentences = text.split(/(?<=\.)\s+(?=[A-Z])/).map((part) => part.trim()).filter(Boolean);
  return sentences.length > 0 ? sentences : [text];
}
