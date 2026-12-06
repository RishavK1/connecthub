import serverless from 'serverless-http';
import { parseConfig } from '../../../packages/config/src/index.ts';
import { createApplication } from './app.ts';

// Lambda-compatible entry point: never starts a TCP listener or fixture runtime.
// Each invocation closes its connections, including after startup/request failure.
export function netlifyHandler(environment: () => NodeJS.ProcessEnv = () => process.env,
  start: typeof createApplication = createApplication) {
  return async (event: object, context: object): Promise<object> => {
    let application: Awaited<ReturnType<typeof createApplication>> | undefined;
    try {
      const config = parseConfig(environment());
      if (config.APP_MODE !== 'auth-test' || config.AUTH_HOSTING !== 'netlify') throw new Error('Hosted authentication profile required');
      application = await start(config);
      return await serverless(application.app.getHttpServer())(event, context);
    } catch {
      return { statusCode: 503, headers: { 'content-type': 'application/json', 'cache-control': 'no-store',
        'x-content-type-options': 'nosniff', 'x-robots-tag': 'noindex, nofollow' },
        body: JSON.stringify({ error: { code: 'UNAVAILABLE', message: 'Service unavailable. Contact the operator.' } }) };
    } finally {
      if (application) await application.close().catch(() => undefined);
    }
  };
}

export const handler = netlifyHandler();
