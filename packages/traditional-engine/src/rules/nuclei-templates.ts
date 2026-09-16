/**
 * Nuclei template catalog. Templates are coverage markers only.
 * The adapter never points Nuclei at a live host and never embeds attack payloads.
 */
export interface NucleiTemplateMeta {
  id: string;
  owasp: string;
  detectorId: string;
  note: string;
}

export const NUCLEI_TEMPLATE_CATALOG: readonly NucleiTemplateMeta[] = [
  {
    id: "omnivigil-owasp-xss-reflected-coverage",
    owasp: "A03:2021-Injection",
    detectorId: "xss-dom",
    note: "Coverage marker for reflected XSS — not executed",
  },
  {
    id: "omnivigil-owasp-ssrf-coverage",
    owasp: "A10:2021-SSRF",
    detectorId: "ssrf-url",
    note: "Coverage marker for SSRF — not executed",
  },
  {
    id: "omnivigil-owasp-open-redirect-coverage",
    owasp: "A01:2021-Broken-Access-Control",
    detectorId: "open-redirect",
    note: "Coverage marker for open redirect — not executed",
  },
  {
    id: "omnivigil-owasp-csrf-coverage",
    owasp: "A01:2021-Broken-Access-Control",
    detectorId: "csrf-missing",
    note: "Coverage marker for CSRF — not executed",
  },
  {
    id: "omnivigil-jwt-none-coverage",
    owasp: "A02:2021-Cryptographic-Failures",
    detectorId: "jwt-misconfiguration",
    note: "Coverage marker for JWT alg=none — not executed",
  },
];

export const NUCLEI_ID_TO_DETECTOR: Record<string, string> = Object.fromEntries(
  NUCLEI_TEMPLATE_CATALOG.map((t) => [t.id, t.detectorId]),
);
