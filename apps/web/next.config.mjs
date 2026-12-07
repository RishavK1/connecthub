import { fileURLToPath } from 'node:url';
const config = {
  ...(process.env.AUTH_HOSTING === 'netlify' ? { output: 'standalone' } : {}),
  agentRules: false,
  experimental: { agentUpgrade: false },
  outputFileTracingRoot: fileURLToPath(new URL('../..', import.meta.url)),
  poweredByHeader: false,
  devIndicators: false,
  async headers() {
    return [{ source: '/:path*', headers: [
      { key: 'X-Content-Type-Options', value: 'nosniff' },
      { key: 'X-Frame-Options', value: 'DENY' },
      { key: 'Referrer-Policy', value: 'no-referrer' },
      { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
      ...((process.env.APP_MODE === 'auth-test' || process.env.AUTH_HOSTING === 'netlify') ? [{ key: 'X-Robots-Tag', value: 'noindex, nofollow' }] : []),
    ] }];
  },
};
export default config;
