export function runSnippet(src: string): unknown {
  return eval(src);
}
