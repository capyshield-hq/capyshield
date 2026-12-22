import type { ReactNode } from "react";
import type { Metadata, Viewport } from "next";
import { JsonLd, SITE_NAME, SITE_URL, VERSION } from "@/lib/seo";
import { Inter, JetBrains_Mono } from "next/font/google";
import { RootProvider } from "fumadocs-ui/provider/next";
import "./global.css";

const inter = Inter({ variable: "--font-inter", subsets: ["latin"], display: "swap" });
const jetbrainsMono = JetBrains_Mono({
  variable: "--font-jetbrains-mono",
  subsets: ["latin"],
  display: "swap",
});

// Pre-paint theme (and desktop sidebar collapse, see docs-shell.tsx): same localStorage key + `.dark` class convention as
// capyshield.com, so one preference themes every CapyShield site.
const themeScript =
  '(function(){try{var m=localStorage.getItem("capyshield-theme");if(m==="dark"||(m!=="light"&&window.matchMedia("(prefers-color-scheme: dark)").matches)){document.documentElement.classList.add("dark")}}catch(e){}try{if(localStorage.getItem("capyshield-sidebar")==="collapsed")document.documentElement.dataset.sidebar="collapsed"}catch(e){}})();';

const base = process.env.NEXT_BASE_PATH ?? "";

const description =
  "One security layer for your code, dependencies, infrastructure, and AI agents. Egress guard, secret scanning, CVE reachability (OpenVEX), and CI, container, Kubernetes and MCP audits, in one self-contained Rust binary. Runs locally. No account, no telemetry.";

export const metadata: Metadata = {
  title: { default: SITE_NAME, template: `%s · ${SITE_NAME}` },
  description,
  // Canonical/OG URLs always use the custom domain, also on the GitHub Pages
  // mirror (NEXT_BASE_PATH), so search engines see one copy of each page.
  metadataBase: new URL(SITE_URL),
  manifest: `${base}/manifest.webmanifest`,
  openGraph: { type: "website", siteName: SITE_NAME, images: ["/og-image.png"] },
  twitter: { card: "summary_large_image", images: ["/og-image.png"] },
};

export const viewport: Viewport = { themeColor: "#059669" };

const siteJsonLd = {
  "@context": "https://schema.org",
  "@graph": [
    {
      "@type": "SoftwareApplication",
      name: "CapyShield",
      description,
      applicationCategory: "SecurityApplication",
      applicationSubCategory: "DeveloperApplication",
      operatingSystem: "Linux, macOS",
      softwareVersion: VERSION,
      license: "https://www.apache.org/licenses/LICENSE-2.0",
      url: "https://capyshield.com",
      sameAs: ["https://github.com/capyshield-hq/capyshield"],
      offers: { "@type": "Offer", price: "0", priceCurrency: "USD" },
    },
    { "@type": "WebSite", name: SITE_NAME, url: `${SITE_URL}/`, inLanguage: "en" },
  ],
};

export default function Layout({ children }: { children: ReactNode }) {
  return (
    <html
      lang="en"
      suppressHydrationWarning
      className={`${inter.variable} ${jetbrainsMono.variable}`}
    >
      <head>
        <script dangerouslySetInnerHTML={{ __html: themeScript }} />
        <JsonLd data={siteJsonLd} />
      </head>
      <body className="flex min-h-screen flex-col bg-background text-[13px] text-foreground antialiased selection:bg-emerald-100 selection:text-emerald-900">
        <RootProvider
          search={{ enabled: false }}
          theme={{
            attribute: "class",
            defaultTheme: "system",
            enableSystem: true,
            storageKey: "capyshield-theme",
            disableTransitionOnChange: true,
          }}
        >
          {children}
        </RootProvider>
      </body>
    </html>
  );
}
