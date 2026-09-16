export function sanitizePublicApiUrl(raw: string | undefined): string {
  const trimmed = (raw ?? "").trim().replace(/\/$/, "");
  if (trimmed === "") return "";
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return "http://localhost:8080";
    }
    const path = parsed.pathname === "/" ? "" : parsed.pathname.replace(/\/$/, "");
    return `${parsed.origin}${path}`;
  } catch {
    return "http://localhost:8080";
  }
}

export function configuredPublicApiUrl(): string {
  return sanitizePublicApiUrl(
    process.env.OMNIVIGIL_PUBLIC_API_URL ?? process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8080",
  );
}

export function apiBaseUrl(): string {
  if (typeof window !== "undefined") {
    const runtime = window.__OMNIVIGIL_API_URL__;
    if (typeof runtime === "string") return sanitizePublicApiUrl(runtime);
  }
  return configuredPublicApiUrl();
}

declare global {
  interface Window {
    __OMNIVIGIL_API_URL__?: string;
  }
}
