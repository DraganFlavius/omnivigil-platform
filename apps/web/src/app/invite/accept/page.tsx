import { Suspense } from "react";
import { InviteAcceptForm } from "./invite-accept-form";

export default function InviteAcceptPage() {
  return (
    <Suspense fallback={<p className="p-8 text-sm text-muted-foreground">Loading…</p>}>
      <InviteAcceptForm />
    </Suspense>
  );
}
