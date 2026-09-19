export function HtmlBlob({ markup }: { markup: string }) {
  return <span dangerouslySetInnerHTML={{ __html: markup }} />;
}
