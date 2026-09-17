import { cookies } from "next/headers";
import { notFound, redirect } from "next/navigation";
import { ApiError } from "./api";
import { configuredPublicApiUrl } from "./api-base";
import { DEFAULT_REVALIDATE_SECONDS, SESSION_COOKIE } from "./auth-constants";
import { decodeAccessToken, type AccessTokenPayload } from "./jwt";

export { DEFAULT_REVALIDATE_SECONDS, SESSION_COOKIE } from "./auth-constants";

export function internalApiUrl(): string {
  const raw = process.env.OMNIVIGIL_INTERNAL_API_URL ?? configuredPublicApiUrl();
  return raw.replace(/\/$/, "");
}

export async function getServerToken(): Promise<string | null> {
  const jar = await cookies();
  return jar.get(SESSION_COOKIE)?.value ?? null;
}

export async function requireTenantSession(tenantId: string): Promise<{
  token: string;
  payload: AccessTokenPayload;
}> {
  const token = await getServerToken();
  if (!token) redirect("/login");
  const payload = decodeAccessToken(token);
  if (!payload || payload.tid !== tenantId) notFound();
  return { token, payload };
}

type ServerFetchInit = Omit<RequestInit, "cache"> & {
  revalidate?: number | false;
  tags?: string[];
};

export async function serverApi<T>(path: string, init: ServerFetchInit = {}): Promise<T> {
  const token = await getServerToken();
  if (!token) {
    throw new ApiError(401, "unauthenticated", "Sign in required.");
  }
  const { revalidate = DEFAULT_REVALIDATE_SECONDS, tags, headers, ...rest } = init;
  const next: { revalidate?: number; tags?: string[] } = {};
  if (typeof revalidate === "number") next.revalidate = revalidate;
  if (tags) next.tags = tags;
  const response = await fetch(`${internalApiUrl()}${path}`, {
    ...rest,
    headers: {
      Accept: "application/json",
      ...(rest.body ? { "Content-Type": "application/json" } : {}),
      Authorization: `Bearer ${token}`,
      ...headers,
    },
    cache: revalidate === false ? "no-store" : "force-cache",
    next,
  });
  if (response.status === 401) {
    throw new ApiError(401, "unauthenticated", "Sign in required.");
  }
  if (response.status === 404) {
    throw new ApiError(404, "not_found", "Resource not found.");
  }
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
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

export function rerouteApiError(error: unknown): never {
  if (error instanceof ApiError && error.status === 401) redirect("/login");
  if (error instanceof ApiError && error.status === 404) notFound();
  throw error;
}
