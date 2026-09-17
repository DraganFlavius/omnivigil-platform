import { NextResponse } from "next/server";
import { SESSION_COOKIE } from "@/lib/auth-constants";
import { decodeAccessToken } from "@/lib/jwt";

export async function POST(request: Request) {
  const body = (await request.json().catch(() => null)) as { token?: unknown } | null;
  const token = typeof body?.token === "string" ? body.token : "";
  const payload = decodeAccessToken(token);
  if (!payload) {
    return NextResponse.json({ error: "invalid token" }, { status: 400 });
  }
  const maxAge = payload.exp ? Math.max(60, payload.exp - Math.floor(Date.now() / 1000)) : 60 * 60 * 8;
  const response = NextResponse.json({ ok: true, tenantId: payload.tid });
  response.cookies.set(SESSION_COOKIE, token, {
    httpOnly: true,
    sameSite: "lax",
    path: "/",
    maxAge,
    secure: process.env.NODE_ENV === "production",
  });
  return response;
}

export async function DELETE() {
  const response = NextResponse.json({ ok: true });
  response.cookies.set(SESSION_COOKIE, "", {
    httpOnly: true,
    sameSite: "lax",
    path: "/",
    maxAge: 0,
  });
  return response;
}
