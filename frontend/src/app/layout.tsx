import localFont from "next/font/local";
import type { Metadata, Viewport } from "next";
import "./globals.css";
import ShellLayout from "@/components/shellLayout";
import SWRegister from "@/components/swRegister";

// Self-hosted variable faces (already in the repo at src/app/fonts) — CSP-safe
// (served under /_next/, i.e. default-src 'self'), no CDN. Geist for the UI,
// Geist Mono for every figure.
const geist = localFont({ src: "./fonts/GeistVF.woff", variable: "--font-ui" });
const geistMono = localFont({ src: "./fonts/GeistMonoVF.woff", variable: "--font-mono" });

// SOTA: this meta CSP is INTERSECTED by the browser with the nginx HTTP-header
// CSP. Keep the two in lock-step — drift here silently re-blocks a directive that
// the header allows. 'unsafe-inline' is required for Next App Router's inline
// flight-data scripts (self.__next_f.push) to hydrate.
const CSP =
  "default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; " +
  "style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
  "connect-src 'self' ws: wss:;";

export const metadata: Metadata = {
  title: "OMEGA-FORTRESS — Pi 5 Enclave Console",
  description: "Multi-page cryptographic console for the PI5-OMEGA-VAULT daemon stack.",
  manifest: "/manifest.webmanifest",
  other: {
    "Content-Security-Policy": CSP,
  },
};

export const viewport: Viewport = { themeColor: "#0a0b0c" };

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${geist.variable} ${geistMono.variable}`} style={{ colorScheme: "dark" }}>
      <body>
        <ShellLayout>{children}</ShellLayout>
        <SWRegister />
      </body>
    </html>
  );
}
