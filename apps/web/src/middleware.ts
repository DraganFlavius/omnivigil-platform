import { NextResponse, type NextRequest } from "next/server";
import { API_SESSION_COOKIE, SESSION_COOKIE } from "@/lib/auth-constants";

function isProtected(pathname: string): boolean {
  return (
    pathname.startsWith("/t/") ||
    pathname === "/projects" ||
    pathname.startsWith("/projects/") ||
    pathname === "/settings" ||
    pathname.startsWith("/settings/")
  );
}

export function middleware(request: NextRequest) {
  if (!isProtected(request.nextUrl.pathname)) {
    return NextResponse.next();
  }
  const token =
    request.cookies.get(SESSION_COOKIE)?.value ?? request.cookies.get(API_SESSION_COOKIE)?.value;
  if (!token) {
    const login = new URL("/login", request.url);
    login.searchParams.set("next", request.nextUrl.pathname);
    return NextResponse.redirect(login);
  }
  return NextResponse.next();
}

export const config = {
  matcher: ["/t/:path*", "/projects", "/projects/:path*", "/settings", "/settings/:path*"],
};
