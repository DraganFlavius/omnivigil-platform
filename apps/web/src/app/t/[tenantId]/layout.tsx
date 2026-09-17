import { AppNav } from "@/components/app-nav";
import type { ReactNode } from "react";

export default function TenantLayout({ children }: { children: ReactNode }) {
  return (
    <div className="min-h-screen">
      <AppNav />
      {children}
    </div>
  );
}
