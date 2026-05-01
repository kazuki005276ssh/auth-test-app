import type { NextConfig } from 'next';

const nextConfig: NextConfig = {
  // Static export for S3 deployment
  output: 'export',
  trailingSlash: true,
  images: { unoptimized: true },
};

export default nextConfig;
