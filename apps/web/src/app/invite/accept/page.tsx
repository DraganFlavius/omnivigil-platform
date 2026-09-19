import { Suspense } from "react";
import { InviteAcceptPageClient } from "./invite-accept-page-client";

export default function InviteAcceptPage() {
  return (
    <Suspense fallback={<p className="p-8 text-sm text-muted-foreground">Loading…</p>}>
      <InviteAcceptPageClient />
    </Suspense>
  );
}
