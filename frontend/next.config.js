/** @type {import('next').NextConfig} */
const nextConfig = {
  // Static export -> frontend/out/ (GitHub Pages + Docker static serve).
  output: 'export',
  // Trailing-slash routes: emits route/index.html so clean URLs (/passwords)
  // resolve on a flat static host. Without this, the export writes flat
  // passwords.html and every sub-route in the nav 404s.
  trailingSlash: true,
  // The WASM bundle is loaded from /public (copied by `make wasm`); keep it
  // out of the Next image cache so a fresh bundle is always served.
  eslint: { ignoreDuringBuilds: false },
};

module.exports = nextConfig;
