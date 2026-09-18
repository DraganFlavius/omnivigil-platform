import type { Metadata } from "next";
import type { ReactNode } from "react";
import { configuredPublicApiUrl } from "@/lib/api-base";
import "./globals.css";

export const metadata: Metadata = {
  title: "OmniVigil",
  description: "Ethical vulnerability intelligence for blockchain and traditional applications.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  const apiUrl = configuredPublicApiUrl();
  return (
    <html lang="en" className="dark" suppressHydrationWarning>
      <body className="min-h-screen bg-background font-sans">
        <script
          dangerouslySetInnerHTML={{
            __html: `window.__OMNIVIGIL_API_URL__=${JSON.stringify(apiUrl)};`,
          }}
        />
        {children}
      </body>
    </html>
  );
}
