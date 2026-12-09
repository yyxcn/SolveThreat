import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "ThreatForge — Solana Security Analysis",
  description: "Static analysis and threat modeling for Solana / Anchor programs",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="antialiased bg-[#09090b]">{children}</body>
    </html>
  );
}
