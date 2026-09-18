import { NextResponse } from "next/server";
import { API_SESSION_COOKIE, SESSION_COOKIE } from "@/lib/auth-constants";
import { internalApiUrl } from "@/lib/server-api";

function sessionToken(cookieHeader: string): string | null {
  const token =
    cookieHeader.match(new RegExp(`(?:^|; )${SESSION_COOKIE}=([^;]*)`))?.[1] ??
    cookieHeader.match(new RegExp(`(?:^|; )${API_SESSION_COOKIE}=([^;]*)`))?.[1];
  return token ? decodeURIComponent(token) : null;
}

async function proxy(request: Request, context: { params: Promise<{ path: string[] }> }) {
  const { path } = await context.params;
  const incoming = new URL(request.url);
  const target = `${internalApiUrl()}/v1/${path.join("/")}${incoming.search}`;
  const token = sessionToken(request.headers.get("cookie") ?? "");
  const bearer = request.headers.get("authorization");
  if (!token && !bearer) {
    return NextResponse.json({ error: { code: "unauthorized", message: "Sign in required." } }, { status: 401 });
  }

  const headers: Record<string, string> = { Accept: "application/json" };
  const contentType = request.headers.get("content-type");
  if (contentType) headers["Content-Type"] = contentType;
  headers.Authorization = bearer ?? `Bearer ${token}`;

  const method = request.method.toUpperCase();
  const body = method === "GET" || method === "HEAD" ? undefined : await request.text();

  let upstream: Response;
  try {
    upstream = await fetch(target, {
      method,
      headers,
      body: body && body.length > 0 ? body : undefined,
    });
  } catch {
    return NextResponse.json({ error: { code: "network", message: "network" } }, { status: 502 });
  }

  const text = await upstream.text();
  return new NextResponse(text, {
    status: upstream.status,
    headers: {
      "content-type": upstream.headers.get("content-type") ?? "application/json",
    },
  });
}

export const GET = proxy;
export const POST = proxy;
export const PUT = proxy;
export const PATCH = proxy;
export const DELETE = proxy;
