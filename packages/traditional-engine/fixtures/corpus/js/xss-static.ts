export function staticInner(el: { innerHTML: string }): void {
  el.innerHTML = "<p>ok</p>";
}

export function staticHtml(): { dangerouslySetInnerHTML: { __html: string } } {
  return { dangerouslySetInnerHTML: { __html: "<p>ok</p>" } };
}
