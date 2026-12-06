import { z } from 'zod';
import { boundedHttp } from '../../integration-core/src/http.ts';
import type { ProviderHttp } from '../../integration-core/src/index.ts';
import type { OAuthAdapter, ProviderTokens } from '../../integration-core/src/oauth.ts';
import { AppError } from '../../contracts/src/index.ts';
import { identifyLinear } from './linear.ts';
export const linearOAuthScopes = ['read', 'issues:create', 'comments:create'] as const;
const tokenSchema = z.object({
  access_token: z.string().min(1).max(16384), refresh_token: z.string().min(1).max(16384),
  expires_in: z.number().int().min(61).max(86400), token_type: z.literal('Bearer'),
  scope: z.union([z.string().min(1).max(4096), z.array(z.string().min(1).max(100)).max(100)]),
});
export function linearOAuthAdapter(options: {
  clientId: string; clientSecret: string; callbackUri: string;
  boundary?: { oauthHttp: () => ProviderHttp; apiHttp: (token: string) => ProviderHttp };
}): OAuthAdapter {
  if (!/^[A-Za-z0-9_.-]{1,256}$/.test(options.clientId) || !options.clientSecret || options.clientSecret.length > 4096 || !URL.canParse(options.callbackUri)) throw new Error('Invalid Linear OAuth configuration');
  const callback = new URL(options.callbackUri);
  if (callback.protocol !== 'https:' || callback.pathname !== '/v1/oauth/callback/linear' || callback.username || callback.password ||
      callback.port || callback.search || callback.hash) throw new Error('Linear callback requires a fixed HTTPS URI');
  const oauth = () => options.boundary?.oauthHttp() ?? boundedHttp({
    base: 'https://api.linear.app', allowedHosts: ['api.linear.app'], token: '', oauthErrorResponses: true, allowEmptySuccess: true,
  });
  async function tokenRequest(parameters: Record<string, string>): Promise<ProviderTokens> {
    const raw = (await oauth().request({ method: 'POST', path: '/oauth/token', safeRead: false,
      form: { client_id: options.clientId, client_secret: options.clientSecret, ...parameters },
    })).data;
    const error = z.object({ error: z.string().max(80) }).safeParse(raw);
    if (error.success) {
      if (['invalid_grant', 'access_denied', 'invalid_token'].includes(error.data.error)) throw new AppError('RECONNECT_REQUIRED', 'Linear authorization expired or was revoked. Reconnect.', 403);
      if (['server_error', 'temporarily_unavailable'].includes(error.data.error)) throw new AppError('PROVIDER_ERROR', 'Linear token service unavailable. No token operation is automatically replayed.', 502);
      throw new AppError('UNAVAILABLE', 'Linear OAuth configuration or authorization request is unsupported.', 503);
    }
    const parsed = tokenSchema.safeParse(raw);
    if (!parsed.success) throw new AppError('RECONNECT_REQUIRED', 'Linear did not return a complete rotating token pair with verified scopes. Reconnect.', 403);
    const value = parsed.data;
    const scopes = typeof value.scope === 'string' ? value.scope.split(/\s+/) : value.scope;
    if (!scopes.includes('read')) throw new AppError('RECONNECT_REQUIRED', 'Linear read permission is missing. Reconnect.', 403);
    return { accessToken: value.access_token, refreshToken: value.refresh_token,
      expiresAt: Date.now() + value.expires_in * 1000,
      refreshExpiresAt: Date.now() + 30 * 86400 * 1000,
      grantedScopes: [...new Set(scopes)].filter(scope => (linearOAuthScopes as readonly string[]).includes(scope)),
    };
  }
  return {
    provider: 'linear', source: 'live', installationRequired: false, revocationScope: 'grant',
    authorizationUrl(input) {
      if (input.callbackUri !== options.callbackUri || !/^[A-Za-z0-9_-]{43}$/.test(input.state) || !/^[A-Za-z0-9_-]{43}$/.test(input.challenge)) throw new AppError('INVALID_INPUT', 'Invalid Linear authorization initiation.');
      const url = new URL('https://linear.app/oauth/authorize');
      url.search = new URLSearchParams({ client_id: options.clientId, redirect_uri: options.callbackUri,
        response_type: 'code', scope: linearOAuthScopes.join(','), actor: 'user', prompt: 'consent',
        state: input.state, code_challenge: input.challenge, code_challenge_method: 'S256',
      }).toString();
      return url.toString();
    },
    async exchange(input) {
      if (input.callbackUri !== options.callbackUri || !/^[A-Za-z0-9_.-]{1,512}$/.test(input.code) || !/^[A-Za-z0-9._~-]{43,128}$/.test(input.verifier)) throw new AppError('INVALID_INPUT', 'Invalid Linear OAuth callback.');
      return tokenRequest({ grant_type: 'authorization_code', code: input.code, code_verifier: input.verifier, redirect_uri: options.callbackUri });
    },
    async identify(tokens) {
      if (!tokens.grantedScopes?.includes('read')) throw new AppError('RECONNECT_REQUIRED', 'Verified Linear read permission is missing.', 403);
      const http = options.boundary?.apiHttp(tokens.accessToken) ?? boundedHttp({ base: 'https://api.linear.app', allowedHosts: ['api.linear.app'], token: tokens.accessToken });
      const identity = await identifyLinear(http);
      return { ...identity, label: identity.label, permissions: linearOAuthScopes.filter(scope => tokens.grantedScopes!.includes(scope)) };
    },
    async refresh(tokens) {
      if (tokens.refreshExpiresAt === null || tokens.refreshExpiresAt <= Date.now()) throw new AppError('RECONNECT_REQUIRED', 'Linear refresh token expired or lacks a verified lifetime. Reconnect.', 403);
      return tokenRequest({ grant_type: 'refresh_token', refresh_token: tokens.refreshToken });
    },
    async revoke(tokens) {
      // Treat as authorization-wide conservatively; never auto-revoke during
      // callback rollback where another project could share the grant.
      await oauth().request({ method: 'POST', path: '/oauth/revoke', safeRead: false,
        form: { token: tokens.refreshToken, token_type_hint: 'refresh_token' },
      });
      return 'revoked';
    },
  };
}
