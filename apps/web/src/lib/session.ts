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
  return window.sessionStorage.getItem(CSRF_FLAG);
}

export function clearToken(): void {
  window.sessionStorage.removeItem(UI_FLAG);
  window.sessionStorage.removeItem(CSRF_FLAG);
}

export async function persistSession(token: string, csrf?: string): Promise<void> {
  setSignedInFlag(csrf);
  await fetch("/api/session", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token }),
  });
}

export async function endSession(): Promise<void> {
  clearToken();
  await fetch("/api/session", { method: "DELETE" });
}
