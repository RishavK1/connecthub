import { z } from 'zod';
import { boundedHttp } from '../../integration-core/src/http.ts';
import type { ProviderHttp } from '../../integration-core/src/index.ts';
import type { OAuthAdapter, ProviderTokens } from '../../integration-core/src/oauth.ts';
import { AppError } from '../../contracts/src/index.ts';
import { hubspotPermissions, identifyHubspot } from './hubspot.ts';

export const hubspotOAuthScopes = ['oauth', ...hubspotPermissions] as const;
const responseSchema = z.object({
  access_token: z.string().min(1).max(16384), refresh_token: z.string().min(1).max(16384).optional(),
  token_type: z.enum(['bearer', 'Bearer']), expires_in: z.number().int().min(61).max(86400),
  scopes: z.array(z.string().min(1).max(256)).max(100).optional(),
});
export function hubspotOAuthAdapter(options: {
  clientId: string; clientSecret: string; callbackUri: string;
  boundary?: { oauthHttp: () => ProviderHttp };
}): OAuthAdapter {
  if (!/^[A-Za-z0-9_.-]{1,256}$/.test(options.clientId) || !options.clientSecret || options.clientSecret.length > 4096 ||
      !URL.canParse(options.callbackUri)) throw new Error('Invalid HubSpot OAuth configuration');
  const callback = new URL(options.callbackUri);
  if (callback.protocol !== 'https:' || callback.pathname !== '/v1/oauth/callback/hubspot' ||
      callback.username || callback.password || callback.port || callback.search || callback.hash) throw new Error('HubSpot callback requires a fixed HTTPS URI');
  // The current official OAuth guide specifies api.hubspot.com. CRM tool
  // transport remains independently fixed to api.hubapi.com.
  const http = () => options.boundary?.oauthHttp() ?? boundedHttp({
    base: 'https://api.hubspot.com', allowedHosts: ['api.hubspot.com'], token: '', oauthErrorResponses: true,
  });
  async function tokenRequest(parameters: Record<string, string>, previous?: ProviderTokens): Promise<ProviderTokens> {
    const response = (await http().request({ method: 'POST', path: '/oauth/2026-09/token', safeRead: false,
      form: { client_id: options.clientId, client_secret: options.clientSecret, ...parameters },
    })).data;
    const error = z.object({ error: z.string().max(80) }).safeParse(response);
    if (error.success) {
      if (['invalid_grant', 'access_denied', 'invalid_token'].includes(error.data.error)) throw new AppError('RECONNECT_REQUIRED', 'HubSpot authorization expired, was revoked or denied. Reconnect.', 403);
      if (['server_error', 'temporarily_unavailable'].includes(error.data.error)) throw new AppError('PROVIDER_ERROR', 'HubSpot authorization service unavailable. Token operations are not automatically retried.', 502);
      throw new AppError('UNAVAILABLE', 'HubSpot OAuth configuration or authorization request is unsupported.', 503);
    }
    const parsed = responseSchema.safeParse(response);
    if (!parsed.success) throw new AppError('PROVIDER_ERROR', 'HubSpot returned an unsupported token response.', 502);
    const token = parsed.data;
    const refreshToken = token.refresh_token ?? previous?.refreshToken;
    if (!refreshToken) throw new AppError('RECONNECT_REQUIRED', 'HubSpot did not return offline authorization. Start a new connection.', 403);
    const scopes = token.scopes ?? previous?.grantedScopes;
    return { accessToken: token.access_token, refreshToken, expiresAt: Date.now() + token.expires_in * 1000,
      refreshExpiresAt: previous?.refreshExpiresAt ?? null,
      ...(scopes ? { grantedScopes: scopes.filter(scope => (hubspotOAuthScopes as readonly string[]).includes(scope)) } : {}),
    };
  }
  return {
    provider: 'hubspot', source: 'live', installationRequired: false, revocationScope: 'unsupported',
    authorizationUrl(input) {
      if (input.callbackUri !== options.callbackUri || !/^[A-Za-z0-9_-]{43}$/.test(input.state)) throw new AppError('INVALID_INPUT', 'Invalid HubSpot authorization initiation.');
      const url = new URL('https://app.hubspot.com/oauth/authorize');
      // The reviewed current confidential-client guide documents state+client
      // secret, but no PKCE parameter contract. Do not claim PKCE enforcement.
      url.search = new URLSearchParams({ client_id: options.clientId, redirect_uri: options.callbackUri,
        scope: hubspotOAuthScopes.join(' '), state: input.state,
      }).toString();
      return url.toString();
    },
    async exchange(input) {
      if (input.callbackUri !== options.callbackUri || !/^[A-Za-z0-9_.-]{1,512}$/.test(input.code)) throw new AppError('INVALID_INPUT', 'Invalid HubSpot OAuth callback.');
      return tokenRequest({ grant_type: 'authorization_code', code: input.code, redirect_uri: options.callbackUri });
    },
    async identify(tokens) {
      const identity = await identifyHubspot(http(), { clientId: options.clientId, clientSecret: options.clientSecret, accessToken: tokens.accessToken });
      if (!identity.permissions.length) throw new AppError('RECONNECT_REQUIRED', 'No supported HubSpot CRM permissions remain. Reconnect to review access.', 403);
      return { ...identity, label: `HubSpot account ${identity.reference}` };
    },
    async refresh(tokens) {
      if (tokens.refreshExpiresAt !== null && tokens.refreshExpiresAt <= Date.now()) throw new AppError('RECONNECT_REQUIRED', 'HubSpot offline authorization expired. Reconnect.', 403);
      return tokenRequest({ grant_type: 'refresh_token', refresh_token: tokens.refreshToken }, tokens);
    },
    async revoke() {
      // Do not use deprecated token-in-URL endpoints or infer revocation from
      // deleting local credentials. Current upstream revocation unverified.
      return 'unsupported';
    },
  };
}
