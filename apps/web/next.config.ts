import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  reactStrictMode: true,
  output: "standalone",
  transpilePackages: ["@omnivigil/core", "@omnivigil/reporting", "@omnivigil/correlation"],
};

export default nextConfig;
