import { NextResponse } from "next/server";
import { API_SESSION_COOKIE, CSRF_COOKIE, SESSION_COOKIE } from "@/lib/auth-constants";
import { decodeAccessToken } from "@/lib/jwt";
import { internalApiUrl } from "@/lib/server-api";

type LoginBody = {
  email?: unknown;
  password?: unknown;
  token?: unknown;
};

function cookieBase(maxAge: number) {
  return {
    path: "/" as const,
    sameSite: "lax" as const,
    secure: process.env.NODE_ENV === "production",
    maxAge,
  };
}

function attachSessionCookies(response: NextResponse, accessToken: string, csrfToken: string | undefined, maxAge: number) {
  const base = cookieBase(maxAge);
  response.cookies.set(SESSION_COOKIE, accessToken, { ...base, httpOnly: true });
  response.cookies.set(API_SESSION_COOKIE, accessToken, { ...base, httpOnly: true });
  if (csrfToken) {
    response.cookies.set(CSRF_COOKIE, csrfToken, { ...base, httpOnly: false });
  }
}

function errorMessage(status: number, code: string | undefined): string {
  if (status === 401) return "invalid credentials";
  if (status >= 500) return "server error";
  return code ?? "error";
}

export async function POST(request: Request) {
  const body = (await request.json().catch(() => null)) as LoginBody | null;
  const email = typeof body?.email === "string" ? body.email : "";
  const password = typeof body?.password === "string" ? body.password : "";
  const token = typeof body?.token === "string" ? body.token : "";

  if (email && password) {
    let upstream: Response;
    try {
      upstream = await fetch(`${internalApiUrl()}/v1/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });
    } catch {
      return NextResponse.json({ error: { code: "network", message: "network" } }, { status: 502 });
    }
    const payload = (await upstream.json().catch(() => null)) as
      | {
          accessToken?: unknown;
          csrfToken?: unknown;
          expiresIn?: unknown;
          error?: { code?: unknown; message?: unknown };
        }
      | null;
    if (!upstream.ok) {
      const status = upstream.status || 401;
      const code = typeof payload?.error?.code === "string" ? payload.error.code : "unauthorized";
      return NextResponse.json(
        { error: { code, message: errorMessage(status, code) } },
        { status },
      );
    }
    const accessToken = typeof payload?.accessToken === "string" ? payload.accessToken : "";
    const decoded = decodeAccessToken(accessToken);
    if (!accessToken || !decoded) {
      return NextResponse.json({ error: { code: "unauthorized", message: "invalid credentials" } }, { status: 401 });
    }
    const expiresIn = typeof payload?.expiresIn === "number" ? payload.expiresIn : undefined;
    const maxAge = expiresIn
      ? Math.max(60, expiresIn)
      : decoded.exp
        ? Math.max(60, decoded.exp - Math.floor(Date.now() / 1000))
        : 60 * 60 * 8;
    const csrfToken = typeof payload?.csrfToken === "string" ? payload.csrfToken : undefined;
    const response = NextResponse.json({ ok: true, csrfToken: csrfToken ?? null });
    attachSessionCookies(response, accessToken, csrfToken, maxAge);
    return response;
  }

  const payload = decodeAccessToken(token);
  if (!payload) {
    return NextResponse.json({ error: { code: "validation_error", message: "invalid token" } }, { status: 400 });
  }
  const maxAge = payload.exp ? Math.max(60, payload.exp - Math.floor(Date.now() / 1000)) : 60 * 60 * 8;
  const response = NextResponse.json({ ok: true, tenantId: payload.tid });
  attachSessionCookies(response, token, undefined, maxAge);
  return response;
}

export async function GET(request: Request) {
  const cookie = request.headers.get("cookie") ?? "";
  const token =
    cookie.match(new RegExp(`(?:^|; )${SESSION_COOKIE}=([^;]*)`))?.[1] ??
    cookie.match(new RegExp(`(?:^|; )${API_SESSION_COOKIE}=([^;]*)`))?.[1];
  if (!token) {
    return NextResponse.json({ error: { code: "unauthorized", message: "invalid credentials" } }, { status: 401 });
  }
  let upstream: Response;
  try {
    upstream = await fetch(`${internalApiUrl()}/v1/auth/me`, {
      headers: { Authorization: `Bearer ${decodeURIComponent(token)}` },
    });
  } catch {
    return NextResponse.json({ error: { code: "network", message: "network" } }, { status: 502 });
  }
  const payload = await upstream.json().catch(() => null);
  if (!upstream.ok) {
    const status = upstream.status || 401;
    return NextResponse.json(
      { error: { code: "unauthorized", message: errorMessage(status, "unauthorized") } },
      { status },
    );
  }
  return NextResponse.json(payload);
}

export async function DELETE() {
  const response = NextResponse.json({ ok: true });
  const base = cookieBase(0);
  response.cookies.set(SESSION_COOKIE, "", { ...base, httpOnly: true });
  response.cookies.set(API_SESSION_COOKIE, "", { ...base, httpOnly: true });
  response.cookies.set(CSRF_COOKIE, "", { ...base, httpOnly: false });
  return response;
}
