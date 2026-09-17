export function getToken(): string | null {
  if (typeof window === "undefined") return null;
  return window.sessionStorage.getItem("omnivigil.token");
}

export function setToken(token: string): void {
  window.sessionStorage.setItem("omnivigil.token", token);
}

export function clearToken(): void {
  window.sessionStorage.removeItem("omnivigil.token");
}

export async function persistSession(token: string): Promise<void> {
  setToken(token);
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
