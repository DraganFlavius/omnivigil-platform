import { NextResponse } from "next/server";
import { API_SESSION_COOKIE, CSRF_COOKIE, SESSION_COOKIE } from "@/lib/auth-constants";

export function cookieBase(maxAge: number) {
  return {
    path: "/" as const,
    sameSite: "lax" as const,
    secure: process.env.NODE_ENV === "production",
    maxAge,
  };
}

export function attachBrowserSessionCookies(
  response: NextResponse,
  accessToken: string,
  csrfToken: string | undefined,
  maxAge: number,
) {
  const base = cookieBase(maxAge);
  response.cookies.set(SESSION_COOKIE, accessToken, { ...base, httpOnly: true });
  response.cookies.set(API_SESSION_COOKIE, accessToken, { ...base, httpOnly: true });
  if (csrfToken) {
    response.cookies.set(CSRF_COOKIE, csrfToken, { ...base, httpOnly: false });
  }
}

/** Copy sliding-renewal Set-Cookie from the API onto both Next session cookies. */
export function applyUpstreamSessionCookies(response: NextResponse, upstream: Response): void {
  const lines =
    typeof upstream.headers.getSetCookie === "function"
      ? upstream.headers.getSetCookie()
      : (() => {
          const single = upstream.headers.get("set-cookie");
          return single ? [single] : [];
        })();
  let accessToken: string | undefined;
  let csrfToken: string | undefined;
  let maxAge = 60 * 60 * 8;
  for (const line of lines) {
    const sessionMatch = line.match(new RegExp(`(?:^|,\\s*)${API_SESSION_COOKIE}=([^;]+)`));
    if (sessionMatch?.[1]) {
      accessToken = decodeURIComponent(sessionMatch[1]);
      const age = line.match(/Max-Age=(\d+)/i);
      if (age?.[1]) maxAge = Math.max(60, Number(age[1]));
    }
    const csrfMatch = line.match(new RegExp(`(?:^|,\\s*)${CSRF_COOKIE}=([^;]+)`));
    if (csrfMatch?.[1]) csrfToken = decodeURIComponent(csrfMatch[1]);
  }
  if (accessToken) {
    attachBrowserSessionCookies(response, accessToken, csrfToken, maxAge);
  }
}
