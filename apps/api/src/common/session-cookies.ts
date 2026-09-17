import { randomBytes, timingSafeEqual } from "node:crypto";
import type { Response } from "express";

export const SESSION_COOKIE = "omnivigil_session";
export const CSRF_COOKIE = "omnivigil_csrf";
export const CSRF_HEADER = "x-omnivigil-csrf";

export function parseCookieHeader(header: string | undefined, name: string): string | undefined {
  if (!header) return undefined;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    if (key === name) return decodeURIComponent(part.slice(idx + 1).trim());
  }
  return undefined;
}

export function newCsrfToken(): string {
  return randomBytes(32).toString("hex");
}

export function attachSessionCookies(
  res: Response,
  accessToken: string,
  expiresInSec: number,
  csrf = newCsrfToken(),
): string {
  const secure = process.env.NODE_ENV === "production";
  const maxAgeMs = Math.max(60, expiresInSec) * 1000;
  res.cookie(SESSION_COOKIE, accessToken, {
    httpOnly: true,
    secure,
    sameSite: "lax",
    path: "/",
    maxAge: maxAgeMs,
  });
  res.cookie(CSRF_COOKIE, csrf, {
    httpOnly: false,
    secure,
    sameSite: "lax",
    path: "/",
    maxAge: maxAgeMs,
  });
  return csrf;
}

export function clearSessionCookies(res: Response): void {
  const secure = process.env.NODE_ENV === "production";
  res.clearCookie(SESSION_COOKIE, { httpOnly: true, secure, sameSite: "lax", path: "/" });
  res.clearCookie(CSRF_COOKIE, { httpOnly: false, secure, sameSite: "lax", path: "/" });
}

export function csrfRequired(method: string, hasBearerOrApiKey: boolean, hasSessionCookie: boolean): boolean {
  if (hasBearerOrApiKey) return false;
  if (!hasSessionCookie) return false;
  return ["POST", "PUT", "PATCH", "DELETE"].includes(method.toUpperCase());
}

export function csrfMatches(header: string | undefined, cookie: string | undefined): boolean {
  if (!header || !cookie) return false;
  const a = Buffer.from(header);
  const b = Buffer.from(cookie);
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}
