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
