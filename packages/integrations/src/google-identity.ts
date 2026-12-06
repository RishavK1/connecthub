import { z } from 'zod';
import { AppError } from '../../contracts/src/index.ts';
import type { ProviderHttp } from '../../integration-core/src/index.ts';

// Supply a separate bounded client for https://openidconnect.googleapis.com
// in a real OAuth flow. A Sheets document ID is not proof of user identity.
export async function identifyGoogle(identityHttp: ProviderHttp) {
  const result = z.object({ sub: z.string().min(1).max(255).regex(/^[A-Za-z0-9_-]+$/), name: z.string().min(1).max(80).optional() })
    .safeParse((await identityHttp.request({ method: 'GET', path: '/v1/userinfo', safeRead: true })).data);
  if (!result.success) throw new AppError('PROVIDER_ERROR', 'Google returned an unsupported identity.', 502);
  return { reference: result.data.sub, label: result.data.name ?? null };
}
