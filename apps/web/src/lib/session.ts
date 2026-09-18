import { apiBaseUrl } from "./api-base";

const UI_FLAG = "omnivigil.signedIn";
const CSRF_FLAG = "omnivigil.csrf";

/** Non-secret UI flag only. The JWT lives in HttpOnly cookies, not sessionStorage. */
export function getToken(): string | null {
  if (typeof window === "undefined") return null;
  return window.sessionStorage.getItem(UI_FLAG);
}

export function setSignedInFlag(csrfToken?: string): void {
  window.sessionStorage.setItem(UI_FLAG, "1");
  if (csrfToken) window.sessionStorage.setItem(CSRF_FLAG, csrfToken);
}

export function csrfToken(): string | null {
  if (typeof window === "undefined") return null;
  const stored = window.sessionStorage.getItem(CSRF_FLAG);
  if (stored) return stored;
  const match = document.cookie.match(/(?:^|; )omnivigil_csrf=([^;]*)/);
  return match?.[1] ? decodeURIComponent(match[1]) : null;
}

export function clearToken(): void {
  window.sessionStorage.removeItem(UI_FLAG);
  window.sessionStorage.removeItem(CSRF_FLAG);
}

export async function persistSession(token: string, csrf?: string): Promise<void> {
  setSignedInFlag(csrf);
  const response = await fetch("/api/session", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token }),
  });
  if (!response.ok) {
    throw new Error("Unable to persist session.");
  }
}

export async function endSession(): Promise<void> {
  const csrf = csrfToken();
  try {
    await fetch(`${apiBaseUrl()}/v1/auth/logout`, {
      method: "POST",
      credentials: "include",
      headers: {
        "Content-Type": "application/json",
        ...(csrf ? { "X-Omnivigil-CSRF": csrf } : {}),
      },
    });
  } catch {
    // Cookie clear on the Next side still proceeds.
  }
  clearToken();
  await fetch("/api/session", { method: "DELETE" });
}
