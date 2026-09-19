import { NextResponse } from "next/server";
import { decodeAccessToken } from "@/lib/jwt";
import { internalApiUrl } from "@/lib/server-api";
import { attachBrowserSessionCookies } from "@/lib/session-cookies";

export async function POST(request: Request) {
  const body = (await request.json().catch(() => null)) as {
    token?: unknown;
    name?: unknown;
    password?: unknown;
  } | null;
  const token = typeof body?.token === "string" ? body.token : "";
  const name = typeof body?.name === "string" ? body.name : "";
  const password = typeof body?.password === "string" ? body.password : "";
  if (!token || !name || !password) {
    return NextResponse.json(
      { error: { code: "validation_error", message: "token, name, and password are required" } },
      { status: 400 },
    );
  }

  let upstream: Response;
  try {
    upstream = await fetch(`${internalApiUrl()}/v1/auth/invite/accept`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token, name, password }),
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
    const code = typeof payload?.error?.code === "string" ? payload.error.code : "unauthorized";
    const message =
      typeof payload?.error?.message === "string" ? payload.error.message : code;
    return NextResponse.json({ error: { code, message } }, { status: upstream.status || 401 });
  }

  const accessToken = typeof payload?.accessToken === "string" ? payload.accessToken : "";
  const decoded = decodeAccessToken(accessToken);
  if (!accessToken || !decoded) {
    return NextResponse.json({ error: { code: "unauthorized", message: "invalid session" } }, { status: 401 });
  }
  const expiresIn = typeof payload?.expiresIn === "number" ? payload.expiresIn : undefined;
  const maxAge = expiresIn
    ? Math.max(60, expiresIn)
    : decoded.exp
      ? Math.max(60, decoded.exp - Math.floor(Date.now() / 1000))
      : 60 * 60 * 8;
  const csrfToken = typeof payload?.csrfToken === "string" ? payload.csrfToken : undefined;
  const response = NextResponse.json({ ok: true, csrfToken: csrfToken ?? null });
  attachBrowserSessionCookies(response, accessToken, csrfToken, maxAge);
  return response;
}
