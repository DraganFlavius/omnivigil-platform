export function Safe({ html }: { html: string }) {
  return <div dangerouslySetInnerHTML={{ __html: sanitize(html) }} />;
}

function sanitize(s: string): string {
  return s;
}
