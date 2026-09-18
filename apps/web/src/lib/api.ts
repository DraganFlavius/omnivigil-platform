import { apiBaseUrl } from "./api-base";
import { csrfToken } from "./session";

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

function requestUrl(path: string): string {
  if (typeof window !== "undefined") {
    return `/api${path}`;
  }
  return `${apiBaseUrl()}${path}`;
}

export async function apiFetch<T>(
  path: string,
  init: RequestInit & { token?: string } = {},
): Promise<T> {
  const { token, headers, ...rest } = init;
  const csrf = csrfToken();
  const method = (rest.method ?? "GET").toString().toUpperCase();
  const bearer =
    token && (token.includes(".") || token.startsWith("ovig_")) ? token : undefined;
  const response = await fetch(requestUrl(path), {
    ...rest,
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      ...(bearer ? { Authorization: `Bearer ${bearer}` } : {}),
      ...(csrf && method !== "GET" && method !== "HEAD" ? { "X-Omnivigil-CSRF": csrf } : {}),
      ...headers,
    },
  });
  if (!response.ok) {
    const body = (await response.json().catch(() => null)) as
      | { error?: { code?: string; message?: string } }
      | null;
    throw new ApiError(
      response.status,
      body?.error?.code ?? "internal",
      body?.error?.message ?? response.statusText,
    );
  }
  if (response.status === 204) {
    return undefined as T;
  }
  return (await response.json()) as T;
}
