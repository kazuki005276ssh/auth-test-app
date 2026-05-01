import type { NextConfig } from 'next';

const nextConfig: NextConfig = {
  // Static export: generates a fully static site in /out directory
  // Deployed to S3 + served via CloudFront
  output: 'export',
  trailingSlash: true,
  images: {
    // Required for static export (no Next.js image optimization server)
    unoptimized: true,
  },
};

export default nextConfig;
