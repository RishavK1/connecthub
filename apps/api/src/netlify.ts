import serverless from 'serverless-http';
import type { IncomingMessage } from 'node:http';
import { parseConfig, ConfigurationError } from '../../../packages/config/src/index.ts';
import { createApplication } from './app.ts';

// Lambda-compatible entry point: never starts a TCP listener or fixture runtime.
// Keep only infrastructure in a warm Lambda. Every request still verifies its
// own identity, ownership and current policy; no session or result cache.
export function netlifyHandler(environment: () => NodeJS.ProcessEnv = () => process.env,
  start: typeof createApplication = createApplication) {
  let warm: Promise<Awaited<ReturnType<typeof createApplication>>> | undefined;
  return async (event: object, context: object): Promise<object> => {
    let application: Awaited<ReturnType<typeof createApplication>> | undefined;
    try {
      const config = parseConfig(environment());
      if (config.AUTH_HOSTING !== 'netlify' || !(config.APP_MODE === 'auth-test' || (config.APP_MODE === 'live-test' && config.DEVELOPMENT_ACCESS === 'github-read-only'))) throw new Error('Reviewed hosted development profile required');
      if (!warm) warm = start(config).catch(error => { warm = undefined; throw error; });
      application = await warm;
      if ('callbackWaitsForEmptyEventLoop' in context) (context as { callbackWaitsForEmptyEventLoop: boolean }).callbackWaitsForEmptyEventLoop = false;
      return await serverless(application.app.getHttpServer(), {
        request(request: IncomingMessage, incoming: { headers?: Record<string, string>; multiValueHeaders?: Record<string, string[]> }) {
          // serverless-http populates headers but leaves rawHeaders empty. The
          // MCP SDK's Node/Web bridge materializes headers from rawHeaders.
          // Preserve multi-values so our duplicate-header rejection still works.
          const multi = incoming.multiValueHeaders ?? {};
          const multiNames = new Set(Object.keys(multi).map(name => name.toLowerCase()));
          request.rawHeaders = [
            ...Object.entries(incoming.headers ?? {}).filter(([name]) => !multiNames.has(name.toLowerCase())).flatMap(([name, value]) => [name, value]),
            ...Object.entries(multi).flatMap(([name, values]) => values.flatMap(value => [name, value])),
          ];
        },
      })(event, context);
    } catch (error) {
      warm = undefined;
      if (application) await application.close().catch(() => undefined);
      if (error instanceof ConfigurationError) console.error('Hosted API configuration invalid:', error.variables.join(', '));
      else console.error('Hosted API initialization/request failed; values suppressed.');
      return { statusCode: 503, headers: { 'content-type': 'application/json', 'cache-control': 'no-store',
        'x-content-type-options': 'nosniff', 'x-robots-tag': 'noindex, nofollow' },
        body: JSON.stringify({ error: { code: 'UNAVAILABLE', message: 'Service unavailable. Contact the operator.' } }) };
    }
  };
}

export const handler = netlifyHandler();
