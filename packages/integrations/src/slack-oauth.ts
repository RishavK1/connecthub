import { z } from 'zod';
import { AppError } from '../../contracts/src/index.ts';
import { boundedHttp } from '../../integration-core/src/http.ts';
import type { ProviderHttp } from '../../integration-core/src/index.ts';
import type { OAuthAdapter, ProviderTokens } from '../../integration-core/src/oauth.ts';
import { slackManifest, slackRequest } from './slack.ts';

export const slackOAuthScopes = slackManifest.permissions;
const teamId = z.string().regex(/^T[A-Z0-9]{8,20}$/);
const botUserId = z.string().regex(/^U[A-Z0-9]{8,20}$/);
const tokenSchema = z.object({
  ok: z.literal(true), access_token: z.string().min(1).max(16384), token_type: z.literal('bot'),
  scope: z.string().min(1).max(4096), refresh_token: z.string().min(1).max(16384),
  expires_in: z.number().int().min(61).max(43200),
  team: z.object({ id: teamId }).optional(), bot_user_id: botUserId.optional(),
  is_enterprise_install: z.boolean().optional(),
});
function checkedError(raw: unknown) {
  const parsed = z.object({ ok: z.boolean().optional(), error: z.string().max(100).optional() }).safeParse(raw);
  if (!parsed.success || (parsed.data.ok !== false && !parsed.data.error)) return;
  const error = parsed.data.error ?? '';
  if (['invalid_code', 'invalid_code_verifier', 'invalid_refresh_token', 'invalid_grant', 'access_denied', 'token_revoked', 'token_expired', 'invalid_auth', 'account_inactive'].includes(error)) throw new AppError('RECONNECT_REQUIRED', 'Slack authorization is invalid, expired or revoked. Reconnect.', 403);
  if (error === 'ratelimited') throw new AppError('RATE_LIMITED', 'Slack authorization rate limit reached. Retry later.', 429);
  if (['internal_error', 'fatal_error', 'service_unavailable'].includes(error)) throw new AppError('PROVIDER_ERROR', 'Slack token outcome may be unknown. Token operations are never automatically replayed.', 502);
  throw new AppError('UNAVAILABLE', 'Slack OAuth configuration or installation is unsupported. Check app settings and PKCE eligibility.', 503);
}
export function slackOAuthAdapter(options: {
  clientId: string; clientSecret: string; callbackUri: string;
  boundary?: { oauthHttp: () => ProviderHttp; apiHttp: (token: string) => ProviderHttp };
}): OAuthAdapter {
  if (!/^[A-Za-z0-9_.-]{1,256}$/.test(options.clientId) || !options.clientSecret || options.clientSecret.length > 4096 || !URL.canParse(options.callbackUri)) throw new Error('Invalid Slack OAuth configuration');
  const callback = new URL(options.callbackUri);
  if (callback.protocol !== 'https:' || callback.pathname !== '/v1/oauth/callback/slack' || callback.username || callback.password || callback.port || callback.search || callback.hash) throw new Error('Slack callback requires a fixed HTTPS URI');
  const oauth = () => options.boundary?.oauthHttp() ?? boundedHttp({
    base: 'https://slack.com', allowedHosts: ['slack.com'], token: '', oauthErrorResponses: true,
    headers: { Authorization: `Basic ${Buffer.from(`${options.clientId}:${options.clientSecret}`).toString('base64')}` },
  });
  const api = (token: string) => options.boundary?.apiHttp(token) ?? boundedHttp({ base: 'https://slack.com', allowedHosts: ['slack.com'], token });
  async function tokenRequest(parameters: Record<string, string>, previous?: ProviderTokens): Promise<ProviderTokens> {
    const raw = (await oauth().request({ method: 'POST', path: '/api/oauth.v2.access', form: parameters, safeRead: false })).data;
    checkedError(raw);
    const parsed = tokenSchema.safeParse(raw);
    if (!parsed.success) throw new AppError('RECONNECT_REQUIRED', 'Slack did not issue a rotating bot token pair. Enable token rotation and reconnect; user tokens and nonrotating installs are not accepted.', 403);
    const value = parsed.data;
    if (value.is_enterprise_install) throw new AppError('UNAVAILABLE', 'Organization-wide Slack installation is not supported. Install in one workspace.', 503);
    const reference = value.team && value.bot_user_id ? `${value.team.id}:${value.bot_user_id}` : previous?.providerReference;
    if (!reference || (!previous && (!value.team || !value.bot_user_id))) throw new AppError('RECONNECT_REQUIRED', 'Slack did not identify a workspace bot installation.', 403);
    if (previous?.providerReference && previous.providerReference !== reference) throw new AppError('RECONNECT_REQUIRED', 'Slack installation identity changed. Reconnect.', 403);
    const grantedScopes = [...new Set(value.scope.split(','))].filter(scope => (slackOAuthScopes as readonly string[]).includes(scope));
    if (!grantedScopes.length) throw new AppError('RECONNECT_REQUIRED', 'Slack granted no supported bot permissions.', 403);
    return { accessToken: value.access_token, refreshToken: value.refresh_token, expiresAt: Date.now() + value.expires_in * 1000,
      refreshExpiresAt: null, grantedScopes, providerReference: reference };
  }
  return {
    provider: 'slack', source: 'live', installationRequired: false,
    // Conservatively grant-wide: never revoke a shared installation during rollback.
    revocationScope: 'grant',
    authorizationUrl(input) {
      if (input.callbackUri !== options.callbackUri || !/^[A-Za-z0-9_-]{43}$/.test(input.state) || !/^[A-Za-z0-9_-]{43}$/.test(input.challenge)) throw new AppError('INVALID_INPUT', 'Invalid Slack authorization initiation.');
      const url = new URL('https://slack.com/oauth/v2/authorize');
      url.search = new URLSearchParams({ client_id: options.clientId, redirect_uri: options.callbackUri, scope: slackOAuthScopes.join(','),
        state: input.state, code_challenge: input.challenge, code_challenge_method: 'S256' }).toString();
      return url.toString();
    },
    async exchange(input) {
      if (input.callbackUri !== options.callbackUri || !/^[A-Za-z0-9_.-]{1,512}$/.test(input.code) || !/^[A-Za-z0-9._~-]{43,128}$/.test(input.verifier)) throw new AppError('INVALID_INPUT', 'Invalid Slack OAuth callback.');
      return tokenRequest({ grant_type: 'authorization_code', code: input.code, code_verifier: input.verifier, redirect_uri: options.callbackUri });
    },
    async identify(tokens) {
      const raw = await slackRequest(api(tokens.accessToken), 'auth.test', {});
      const parsed = z.object({ team_id: teamId, user_id: botUserId, bot_id: z.string().regex(/^B[A-Z0-9]{8,20}$/), team: z.string().min(1).max(80), is_enterprise_install: z.boolean().optional() }).safeParse(raw);
      if (!parsed.success) throw new AppError('PROVIDER_ERROR', 'Slack returned an unsupported bot identity.', 502);
      const value = parsed.data;
      if (value.is_enterprise_install || `${value.team_id}:${value.user_id}` !== tokens.providerReference) throw new AppError('RECONNECT_REQUIRED', 'Slack bot identity does not match the authorized workspace installation.', 403);
      const permissions = slackOAuthScopes.filter(scope => tokens.grantedScopes?.includes(scope));
      if (!permissions.length) throw new AppError('RECONNECT_REQUIRED', 'Verified Slack bot permissions are missing.', 403);
      return { reference: `${value.team_id}:${value.bot_id}`, label: value.team, permissions };
    },
    async refresh(tokens) {
      return tokenRequest({ grant_type: 'refresh_token', refresh_token: tokens.refreshToken }, tokens);
    },
    async revoke() {
      // auth.revoke only revokes one rotating access token; it does not remove
      // the installation or its ability to mint tokens. Do not claim otherwise.
      return 'unsupported';
    },
  };
}
