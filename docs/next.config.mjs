import { createMDX } from 'fumadocs-mdx/next';

const basePath = process.env.NEXT_BASE_PATH || '';

/** @type {import('next').NextConfig} */
const config = {
  reactStrictMode: true,
  devIndicators: false,
  // Static export so the site can be hosted on GitHub Pages (no server runtime).
  output: 'export',
  // Pin tracing root to docs/ so a stray package-lock.json in $HOME doesn't warn.
  outputFileTracingRoot: import.meta.dirname,
  images: { unoptimized: true },
  // Project pages live under /<repo>/; a custom domain or user site sets this to "".
  basePath,
  // Inline into client bundles too; otherwise client components (logo, footer)
  // read it as undefined after hydration and lose the prefix.
  env: { NEXT_BASE_PATH: basePath },
  trailingSlash: true,
};

const withMDX = createMDX();

export default withMDX(config);
