import { parseConfig } from '../../../packages/config/src/index.ts';
import { createApplication } from './app.ts';
try {
  const config = parseConfig(process.env);
  const application = await createApplication(config);
  await application.app.listen(Number(new URL(config.API_ORIGIN).port || 4000), config.API_BIND_HOST);
  console.log(config.APP_MODE === 'local' ? 'ConnectHub API ready (local fixtures; no live providers).' : config.APP_MODE === 'auth-test' ? `ConnectHub API ready (real Clerk; ${config.AUTH_DATABASE_PROVIDER === 'supabase' ? 'managed Supabase PostgreSQL' : 'local PostgreSQL'}; providers and payments disabled).` : 'ConnectHub API ready (live-test profile; scoped MCP keys; MCP OAuth unavailable).');
  for (const signal of ['SIGTERM', 'SIGINT'] as const) process.once(signal, () => {
    void application.close().then(() => { process.exitCode = 0; });
  });
} catch {
  console.error('API startup failed. Run pnpm doctor for sanitized configuration and health checks.');
  process.exitCode = 1;
}
