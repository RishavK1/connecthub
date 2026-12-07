import serverless from 'serverless-http';
import { parseConfig, ConfigurationError } from '../../../packages/config/src/index.ts';
import { createApplication } from './app.ts';

// Lambda-compatible entry point: never starts a TCP listener or fixture runtime.
// Each invocation closes its connections, including after startup/request failure.
export function netlifyHandler(environment: () => NodeJS.ProcessEnv = () => process.env,
  start: typeof createApplication = createApplication) {
  return async (event: object, context: object): Promise<object> => {
    let application: Awaited<ReturnType<typeof createApplication>> | undefined;
    try {
      const config = parseConfig(environment());
      if (config.AUTH_HOSTING !== 'netlify' || !(config.APP_MODE === 'auth-test' || (config.APP_MODE === 'live-test' && config.DEVELOPMENT_ACCESS === 'github-read-only'))) throw new Error('Reviewed hosted development profile required');
      application = await start(config);
      return await serverless(application.app.getHttpServer())(event, context);
    } catch (error) {
      if (error instanceof ConfigurationError) console.error('Hosted API configuration invalid:', error.variables.join(', '));
      else console.error('Hosted API initialization/request failed; values suppressed.');
      return { statusCode: 503, headers: { 'content-type': 'application/json', 'cache-control': 'no-store',
        'x-content-type-options': 'nosniff', 'x-robots-tag': 'noindex, nofollow' },
        body: JSON.stringify({ error: { code: 'UNAVAILABLE', message: 'Service unavailable. Contact the operator.' } }) };
    } finally {
      if (application) await application.close().catch(() => undefined);
    }
  };
}

export const handler = netlifyHandler();
