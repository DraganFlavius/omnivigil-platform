/**
 * Minimal PDF 1.4 writer (Helvetica, multi-page text). No native add-ons.
 */
function pdfEscape(text: string): string {
  return text.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
}

function wrap(text: string, width = 96): string[] {
  const words = text.split(/\s+/).filter(Boolean);
  const lines: string[] = [];
  let current = "";
  for (const word of words) {
    const next = current ? `${current} ${word}` : word;
    if (next.length > width) {
      if (current) lines.push(current);
      current = word;
    } else current = next;
  }
  if (current) lines.push(current);
  return lines.length ? lines : [""];
}

export function renderPdfBytes(title: string, sections: Array<{ heading: string; body: string }>): Uint8Array {
  const lines: Array<{ size: number; text: string }> = [
    { size: 18, text: title },
    { size: 10, text: "OMNIVIGIL  ·  OWNER-ONLY  ·  NO EXPLOIT GENERATION" },
  ];
  for (const section of sections) {
    lines.push({ size: 14, text: section.heading });
    for (const raw of section.body.split(/\n/)) {
      for (const wrapped of wrap(raw, 96)) lines.push({ size: 10, text: wrapped });
    }
  }

  const pageHeight = 792;
  const pageWidth = 612;
  const margin = 50;
  const pages: Array<typeof lines> = [[]];
  let y = pageHeight - margin;
  for (const line of lines) {
    const step = line.size + 6;
    if (y - step < margin) {
      pages.push([]);
      y = pageHeight - margin;
    }
    pages[pages.length - 1]!.push(line);
    y -= step;
  }

  const contentStreams = pages.map((page) => {
    let ty = pageHeight - margin;
    const cmds = ["BT"];
    for (const line of page) {
      cmds.push(`/F1 ${line.size} Tf`);
      cmds.push(`1 0 0 1 ${margin} ${ty} Tm`);
      cmds.push(`(${pdfEscape(line.text.slice(0, 200))}) Tj`);
      ty -= line.size + 6;
    }
    cmds.push("ET");
    const stream = cmds.join("\n");
    return `<< /Length ${Buffer.byteLength(stream, "utf8")} >>\nstream\n${stream}\nendstream`;
  });

  const contentStart = 4;
  const pageStart = contentStart + contentStreams.length;
  const pageRefs = pages.map((_, i) => `${pageStart + i} 0 R`).join(" ");
  const catalog = "<< /Type /Catalog /Pages 2 0 R >>";
  const pagesObj = `<< /Type /Pages /Count ${pages.length} /Kids [ ${pageRefs} ] >>`;
  const font = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>";
  const pageObjs = pages.map((_, i) => {
    const contentId = contentStart + i;
    return `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${pageWidth} ${pageHeight}] /Contents ${contentId} 0 R /Resources << /Font << /F1 3 0 R >> >> >>`;
  });

  const all = [catalog, pagesObj, font, ...contentStreams, ...pageObjs];
  const header = "%PDF-1.4\n";
  let offset = Buffer.byteLength(header, "utf8");
  const xref: number[] = [0];
  const chunks: Buffer[] = [Buffer.from(header, "utf8")];
  all.forEach((body, idx) => {
    const obj = `${idx + 1} 0 obj\n${body}\nendobj\n`;
    xref.push(offset);
    const buf = Buffer.from(obj, "utf8");
    chunks.push(buf);
    offset += buf.length;
  });
  const xrefLines = ["xref", `0 ${all.length + 1}`, "0000000000 65535 f "];
  for (let i = 1; i <= all.length; i += 1) {
    xrefLines.push(`${String(xref[i]).padStart(10, "0")} 00000 n `);
  }
  const trailer = `trailer\n<< /Size ${all.length + 1} /Root 1 0 R >>\nstartxref\n${offset}\n%%EOF\n`;
  chunks.push(Buffer.from(`${xrefLines.join("\n")}\n${trailer}`, "utf8"));
  return new Uint8Array(Buffer.concat(chunks));
}
