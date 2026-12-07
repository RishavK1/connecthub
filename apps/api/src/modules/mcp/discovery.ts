import { z } from 'zod';
import type { Config } from '../../../../../packages/config/src/index.ts';
import { AppError } from '../../../../../packages/contracts/src/index.ts';
import { boundedHttp } from '../../../../../packages/integration-core/src/http.ts';
import type { ProviderHttp } from '../../../../../packages/integration-core/src/index.ts';
const metadataSchema = z.object({
  issuer: z.string().url(), authorization_endpoint: z.string().url(), token_endpoint: z.string().url(),
  response_types_supported: z.array(z.string()).max(20), grant_types_supported: z.array(z.string()).max(20),
  code_challenge_methods_supported: z.array(z.string()).max(10), scopes_supported: z.array(z.string()).max(100),
  token_endpoint_auth_methods_supported: z.array(z.string()).max(20),
});
export function authorizationServerDiscovery(config: Pick<Config, 'CLERK_ISSUER'>, boundary?: ProviderHttp) {
  return async () => {
    try {
      const issuer = new URL(config.CLERK_ISSUER);
      const http = boundary ?? boundedHttp({ base: issuer.origin, allowedHosts: [issuer.hostname], token: '', deadline: Date.now() + 5000, maxBytes: 65536 });
      const raw = (await http.request({ method: 'GET', path: '/.well-known/oauth-authorization-server', safeRead: true })).data;
      const data = metadataSchema.parse(raw);
      if (data.issuer !== config.CLERK_ISSUER || new URL(data.authorization_endpoint).origin !== issuer.origin || new URL(data.token_endpoint).origin !== issuer.origin || !data.code_challenge_methods_supported.includes('S256') || !data.response_types_supported.includes('code') || !data.grant_types_supported.includes('authorization_code')) throw new Error();
      // Only documented metadata fields, never proxy arbitrary issuer content or
      // fabricate client-registration support. Clients use the issuer directly.
      return data;
    } catch { throw new AppError('UNAVAILABLE', 'Authorization-server discovery unavailable. Retry later.', 503); }
  };
}
