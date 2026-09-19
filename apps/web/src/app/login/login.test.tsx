import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { LoginForm } from "@/app/login/login-form";

describe("operator login", () => {
  it("login renders", () => {
    const html = renderToStaticMarkup(
      <LoginForm
        email=""
        password=""
        error={null}
        pending={false}
        ssoHref={null}
        onEmail={() => undefined}
        onPassword={() => undefined}
        onSubmit={() => undefined}
      />,
    );
    expect(html).toContain("Sign in");
    expect(html).toContain("Email");
    expect(html).toContain("Show");
    expect(html).not.toContain("localStorage");
    expect(html).not.toContain("Sign in with SSO");
  });

  it("shows session expired when redirected with next=", () => {
    const html = renderToStaticMarkup(
      <LoginForm
        email=""
        password=""
        error={null}
        sessionExpired
        pending={false}
        ssoHref={null}
        onEmail={() => undefined}
        onPassword={() => undefined}
        onSubmit={() => undefined}
      />,
    );
    expect(html).toContain("session expired");
  });

  it("shows Sign in with SSO when OIDC start is available", () => {
    const html = renderToStaticMarkup(
      <LoginForm
        email=""
        password=""
        error={null}
        pending={false}
        ssoHref="http://localhost:8080/v1/auth/oidc/start"
        onEmail={() => undefined}
        onPassword={() => undefined}
        onSubmit={() => undefined}
      />,
    );
    expect(html).toContain("Sign in with SSO");
  });
});
