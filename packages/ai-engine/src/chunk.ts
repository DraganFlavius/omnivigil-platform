export function estimateTokens(text: string): number {
  if (!text) return 0;
  return Math.max(1, Math.ceil(text.length / 4));
}

export interface SourceChunk {
  path: string;
  content: string;
  index: number;
  tokens: number;
}

export interface ChunkOptions {
  maxTokens: number;
  overlapTokens?: number;
}

/**
 * Token-aware chunker. Splits oversized files on newlines; keeps overlap so
 * detectors spanning a boundary still have surrounding context.
 */
export function chunkSources(
  sources: Record<string, string>,
  options: ChunkOptions,
): SourceChunk[] {
  const maxTokens = Math.max(16, options.maxTokens);
  const overlapTokens = Math.max(0, options.overlapTokens ?? Math.min(80, Math.floor(maxTokens / 10)));
  const chunks: SourceChunk[] = [];
  for (const [path, content] of Object.entries(sources)) {
    const tokens = estimateTokens(content);
    if (tokens <= maxTokens) {
      chunks.push({ path, content, index: 0, tokens });
      continue;
    }
    const lines = content.split("\n");
    let buf: string[] = [];
    let bufTokens = 0;
    let index = 0;
    const pushPiece = (piece: string) => {
      const t = estimateTokens(piece);
      if (bufTokens + t > maxTokens && buf.length > 0) {
        flush(true);
      }
      if (t > maxTokens && buf.length === 0) {
        const chars = Math.max(16, maxTokens * 4);
        for (let offset = 0; offset < piece.length; offset += chars) {
          const slice = piece.slice(offset, offset + chars);
          buf.push(slice);
          bufTokens = estimateTokens(buf.join(""));
          flush(true);
        }
        return;
      }
      buf.push(piece);
      bufTokens += t;
    };
    const flush = (overlap = false) => {
      if (buf.length === 0) return;
      const text = buf.join("\n");
      chunks.push({ path, content: text, index, tokens: estimateTokens(text) });
      index += 1;
      if (!overlap || overlapTokens === 0) {
        buf = [];
        bufTokens = 0;
        return;
      }
      const keep: string[] = [];
      let kept = 0;
      for (let i = buf.length - 1; i >= 0; i -= 1) {
        const line = buf[i] ?? "";
        const t = estimateTokens(line);
        if (kept + t > overlapTokens && keep.length > 0) break;
        keep.unshift(line);
        kept += t;
      }
      buf = keep;
      bufTokens = kept;
    };
    for (const line of lines) {
      pushPiece(line);
    }
    flush(false);
  }
  return chunks;
}

export function budgetedContext(chunks: SourceChunk[], maxTokens: number): string {
  const parts: string[] = [];
  let used = 0;
  for (const chunk of chunks) {
    if (used + chunk.tokens > maxTokens) break;
    parts.push(`--- ${chunk.path}#${chunk.index} ---\n${chunk.content}`);
    used += chunk.tokens;
  }
  return parts.join("\n\n");
}
