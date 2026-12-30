import "@fontsource-variable/ibm-plex-sans";
import "@fontsource/ibm-plex-mono/400.css";
import "./globals.css";

import type { Metadata } from "next";
import { connection } from "next/server";
import type { ReactNode } from "react";

export const metadata: Metadata = {
  title: { default: "Network Security Hub", template: "%s | Network Security Hub" },
  robots: { index: false, follow: false },
};

export default async function RootLayout({ children }: { children: ReactNode }) {
  await connection(); // render per request, so each page carries its own script nonce
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
