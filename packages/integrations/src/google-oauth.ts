import { z } from 'zod';
import { boundedHttp } from '../../integration-core/src/http.ts';
import type { ProviderHttp } from '../../integration-core/src/index.ts';
import type { OAuthAdapter, ProviderTokens } from '../../integration-core/src/oauth.ts';
import { AppError } from '../../contracts/src/index.ts';
import { calendarPermissions } from './calendar.ts';
import { sheetsPermission } from './sheets.ts';
import { gmailPermissions, identifyGmail } from './gmail.ts';
import { identifyGoogle } from './google-identity.ts';

export type GoogleProvider = 'calendar' | 'sheets' | 'gmail';
export const googleScopes = {
  calendar: ['openid', 'profile', ...Object.values(calendarPermissions)],
  sheets: ['openid', 'profile', sheetsPermission],
  gmail: ['openid', 'profile', ...Object.values(gmailPermissions)],
} as const;
const tokenSchema = z.object({
  access_token: z.string().min(1).max(16384),
  refresh_token: z.string().min(1).max(16384).optional(),
  expires_in: z.number().int().min(61).max(86400),
  refresh_token_expires_in: z.number().int().positive().max(10 * 366 * 86400).optional(),
  scope: z.string().min(1).max(16384).optional(),
  token_type: z.literal('Bearer'),
});
const normalizeScope = (scope: string) => scope === 'https://www.googleapis.com/auth/userinfo.profile' ? 'profile' : scope;
export function googleOAuthAdapter(options: {
  provider: GoogleProvider; clientId: string; clientSecret: string; callbackUri: string;
  boundary?: { tokenHttp: () => ProviderHttp; apiHttp: (token: string, origin: string, deadline: number) => ProviderHttp };
}): OAuthAdapter {
  const { provider } = options;
  if (!Object.hasOwn(googleScopes, provider) || !/^[A-Za-z0-9_.-]{1,256}$/.test(options.clientId) ||
      !options.clientSecret || options.clientSecret.length > 4096 || !URL.canParse(options.callbackUri)) throw new Error('Invalid Google OAuth configuration');
  const callback = new URL(options.callbackUri);
  if (callback.protocol !== 'https:' || callback.pathname !== `/v1/oauth/callback/${provider}` ||
      callback.username || callback.password || callback.search || callback.hash || callback.port) throw new Error('Google callback requires a fixed HTTPS URI');
  const requested: readonly string[] = googleScopes[provider];
  const productScopes = requested.filter(scope => scope !== 'openid' && scope !== 'profile');
  const tokenHttp = () => options.boundary?.tokenHttp() ?? boundedHttp({
    base: 'https://oauth2.googleapis.com', allowedHosts: ['oauth2.googleapis.com'], token: '',
    oauthErrorResponses: true, allowEmptySuccess: true,
  });
  const api = (token: string, origin: string, deadline: number) => options.boundary?.apiHttp(token, origin, deadline) ?? boundedHttp({
    base: origin, allowedHosts: ['openidconnect.googleapis.com', 'gmail.googleapis.com'], token, deadline,
  });
  function checkError(raw: unknown) {
    const error = z.object({ error: z.string().max(80) }).safeParse(raw);
    if (!error.success) return;
    if (['invalid_grant', 'access_denied', 'invalid_token'].includes(error.data.error)) throw new AppError('RECONNECT_REQUIRED', 'Google authorization expired, was revoked or denied. Start a fresh connection.', 403);
    if (error.data.error === 'temporarily_unavailable' || error.data.error === 'server_error') throw new AppError('PROVIDER_ERROR', 'Google authorization service is temporarily unavailable. Token operations are not automatically retried.', 502);
    throw new AppError('UNAVAILABLE', 'Google OAuth configuration or requested authorization is unsupported. Check server configuration.', 503);
  }
  async function exchange(parameters: Record<string, string>, previous?: ProviderTokens): Promise<ProviderTokens> {
    const raw = (await tokenHttp().request({ method: 'POST', path: '/token', safeRead: false,
      form: { client_id: options.clientId, client_secret: options.clientSecret, ...parameters },
    })).data;
    checkError(raw);
    const parsed = tokenSchema.safeParse(raw);
    if (!parsed.success) throw new AppError('PROVIDER_ERROR', 'Google returned an unsupported token response.', 502);
    const token = parsed.data;
    const refreshToken = token.refresh_token ?? previous?.refreshToken;
    if (!refreshToken) throw new AppError('RECONNECT_REQUIRED', 'Google did not issue offline authorization. Start again and review consent; an existing account token is never borrowed.', 403);
    const granted = token.scope ? [...new Set(token.scope.split(/\s+/).map(normalizeScope))] : previous?.grantedScopes;
    if (!granted || !granted.includes('openid') || !productScopes.some(scope => granted.includes(scope))) {
      throw new AppError('RECONNECT_REQUIRED', 'Google did not verify identity and a requested application permission. Reconnect to review consent.', 403);
    }
    const grantedScopes = granted.filter(scope => requested.includes(scope));
    return {
      accessToken: token.access_token, refreshToken,
      expiresAt: Date.now() + token.expires_in * 1000,
      refreshExpiresAt: token.refresh_token_expires_in !== undefined ? Date.now() + token.refresh_token_expires_in * 1000 :
        // Do not extend an earlier refresh expiry when Google omits it.
        previous?.refreshExpiresAt ?? null,
      grantedScopes,
    };
  }
  return {
    provider, source: 'live', installationRequired: false, revocationScope: 'grant',
    authorizationUrl(input) {
      if (input.callbackUri !== options.callbackUri || !/^[A-Za-z0-9_-]{43}$/.test(input.state) || !/^[A-Za-z0-9_-]{43}$/.test(input.challenge)) throw new AppError('INVALID_INPUT', 'Invalid Google authorization initiation.');
      const url = new URL('https://accounts.google.com/o/oauth2/v2/auth');
      url.search = new URLSearchParams({ client_id: options.clientId, redirect_uri: options.callbackUri, response_type: 'code',
        scope: requested.join(' '), access_type: 'offline', include_granted_scopes: 'false', prompt: 'consent select_account',
        state: input.state, code_challenge: input.challenge, code_challenge_method: 'S256',
      }).toString();
      return url.toString();
    },
    async exchange(input) {
      if (input.callbackUri !== options.callbackUri || !/^[A-Za-z0-9._~-]{43,128}$/.test(input.verifier) ||
          !input.code || input.code.length > 512 || /[\x00-\x20]/.test(input.code)) throw new AppError('INVALID_INPUT', 'Invalid Google OAuth callback.');
      return exchange({ grant_type: 'authorization_code', code: input.code, code_verifier: input.verifier, redirect_uri: options.callbackUri });
    },
    async identify(tokens) {
      if (!tokens.grantedScopes?.includes('openid')) throw new AppError('RECONNECT_REQUIRED', 'Google identity scope is missing.', 403);
      const deadline = Date.now() + 15000;
      // Identify through authenticated HTTPS userinfo, never unverified ID-token
      // claims or a spreadsheet/calendar name. Stable sub is the owner key.
      const identity = await identifyGoogle(api(tokens.accessToken, 'https://openidconnect.googleapis.com', deadline));
      const permissions = productScopes.filter(scope => tokens.grantedScopes!.includes(scope));
      if (!permissions.length) throw new AppError('PERMISSION_REQUIRED', 'No requested Google application permission was granted.', 403);
      if (provider === 'gmail' && !permissions.some(scope => scope === gmailPermissions.read || scope === gmailPermissions.draft)) {
        throw new AppError('PERMISSION_REQUIRED', 'Google did not grant a permission that can verify the Gmail mailbox sender. Review Gmail read or compose consent.', 403);
      }
      const sender = provider === 'gmail' ? await identifyGmail(api(tokens.accessToken, 'https://gmail.googleapis.com', deadline)) : undefined;
      return { reference: identity.reference, label: identity.label ?? identity.reference, permissions,
        ...(sender ? { senderEmail: sender.senderEmail } : {}),
      };
    },
    async refresh(tokens) {
      if (tokens.refreshExpiresAt !== null && tokens.refreshExpiresAt <= Date.now()) throw new AppError('RECONNECT_REQUIRED', 'Google offline authorization expired. Reconnect.', 403);
      return exchange({ grant_type: 'refresh_token', refresh_token: tokens.refreshToken }, tokens);
    },
    async revoke(tokens) {
      // Explicit only: revocation can invalidate other grants for this project.
      // Callback rollback deliberately never calls grant-wide revocation.
      const result = await tokenHttp().request({ method: 'POST', path: '/revoke', safeRead: false, form: { token: tokens.refreshToken } });
      checkError(result.data);
      return 'revoked';
    },
  };
}
