import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { MembersSettingsView } from "@/app/settings/members/members-settings";

describe("members settings view", () => {
  it("viewer sees 403 page", () => {
    const html = renderToStaticMarkup(
      <MembersSettingsView
        me={{
          userId: "u1",
          tenantId: "t1",
          email: "v@example.com",
          name: "Viewer",
          role: "viewer",
          authMethod: "jwt",
        }}
        members={[]}
        email=""
        role="analyst"
        banner={null}
        error={null}
        pending={false}
        showNav={false}
        onEmail={() => undefined}
        onRole={() => undefined}
        onInvite={() => undefined}
        onRemove={() => undefined}
        onDismissBanner={() => undefined}
      />,
    );
    expect(html).toContain("403");
    expect(html).not.toContain(">Invite<");
  });

  it("hides remove on the last owner", () => {
    const html = renderToStaticMarkup(
      <MembersSettingsView
        me={{
          userId: "owner-1",
          tenantId: "t1",
          email: "o@example.com",
          name: "Owner",
          role: "owner",
          authMethod: "jwt",
        }}
        members={[
          {
            userId: "owner-1",
            email: "o@example.com",
            role: "owner",
            status: "active",
          },
          {
            userId: "a1",
            email: "a@example.com",
            role: "analyst",
            status: "active",
          },
        ]}
        email=""
        role="analyst"
        banner={null}
        error={null}
        pending={false}
        showNav={false}
        onEmail={() => undefined}
        onRole={() => undefined}
        onInvite={() => undefined}
        onRemove={() => undefined}
        onDismissBanner={() => undefined}
      />,
    );
    expect(html).toContain("a@example.com");
    // Only one Remove button (for the analyst), not for the last owner.
    expect(html.match(/>Remove</g)?.length ?? 0).toBe(1);
  });
});
