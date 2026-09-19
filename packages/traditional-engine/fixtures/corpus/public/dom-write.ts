export function paint(node: { innerHTML: string }, markup: string): void {
  node.innerHTML = markup;
}
