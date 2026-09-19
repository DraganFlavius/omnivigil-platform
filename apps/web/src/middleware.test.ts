import { describe, expect, it } from "vitest";
import { NextRequest } from "next/server";
import { middleware } from "@/middleware";

describe("operator projects gate", () => {
  it("projects redirect to login if anonymous", () => {
    const request = new NextRequest("http://localhost:3000/projects");
    const response = middleware(request);
    expect(response.status).toBeGreaterThanOrEqual(300);
    expect(response.status).toBeLessThan(400);
    const location = response.headers.get("location") ?? "";
    expect(location).toContain("/login");
    expect(location).toContain("next=%2Fprojects");
  });

  it("project detail redirects to login if anonymous", () => {
    const request = new NextRequest("http://localhost:3000/projects/11111111-1111-4111-8111-111111111111");
    const response = middleware(request);
    const location = response.headers.get("location") ?? "";
    expect(location).toContain("/login");
  });

  it("projects stay put when the session cookie is present", () => {
    const request = new NextRequest("http://localhost:3000/projects", {
      headers: { cookie: "omnivigil_session=test-session" },
    });
    const response = middleware(request);
    expect(response.status).toBeLessThan(300);
  });

  it("after logout (no cookie) GET /projects redirects to login", () => {
    const request = new NextRequest("http://localhost:3000/projects");
    const response = middleware(request);
    expect(response.status).toBeGreaterThanOrEqual(300);
    expect(response.status).toBeLessThan(400);
    const location = response.headers.get("location") ?? "";
    expect(location).toContain("/login");
    expect(location).toContain("next=%2Fprojects");
  });

  it("/settings/members anonymous → /login", () => {
    const request = new NextRequest("http://localhost:3000/settings/members");
    const response = middleware(request);
    expect(response.status).toBeGreaterThanOrEqual(300);
    expect(response.status).toBeLessThan(400);
    const location = response.headers.get("location") ?? "";
    expect(location).toContain("/login");
    expect(location).toContain("next=%2Fsettings%2Fmembers");
  });
});
