import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { InviteAcceptForm } from "@/app/invite/accept/invite-accept-form";

describe("invite accept page", () => {
  it("/invite/accept renders", () => {
    const html = renderToStaticMarkup(
      <InviteAcceptForm
        initialToken="ovinv_preview"
        token="ovinv_preview"
        name=""
        password=""
        error={null}
        pending={false}
        onToken={() => undefined}
        onName={() => undefined}
        onPassword={() => undefined}
        onSubmit={() => undefined}
      />,
    );
    expect(html).toContain("Accept invite");
    expect(html).toContain("Token");
    expect(html).toContain("Name");
    expect(html).toContain("Password");
    expect(html).toContain("ovinv_preview");
    expect(html).not.toContain("localStorage");
    expect(html).not.toContain("dangerouslySetInnerHTML");
    expect(html).not.toContain(":8080");
  });

  it("shows invite expired or invalid on 401", () => {
    const html = renderToStaticMarkup(
      <InviteAcceptForm
        token=""
        name=""
        password=""
        error="invite expired or invalid"
        pending={false}
        onToken={() => undefined}
        onName={() => undefined}
        onPassword={() => undefined}
        onSubmit={() => undefined}
      />,
    );
    expect(html).toContain("invite expired or invalid");
  });
});
