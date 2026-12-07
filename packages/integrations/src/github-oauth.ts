import { z } from 'zod';
import { boundedHttp } from '../../integration-core/src/http.ts';
import type { ProviderHttp } from '../../integration-core/src/index.ts';
import type { OAuthAdapter, ProviderTokens } from '../../integration-core/src/oauth.ts';
import { AppError } from '../../contracts/src/index.ts';
import { identifyGithub, githubManifest } from './github.ts';
import { randomUUID } from 'node:crypto';
const tokenSchema = z.object({
  access_token: z.string().regex(/^ghu_[A-Za-z0-9]+$/).max(4096),
  refresh_token: z.string().regex(/^ghr_[A-Za-z0-9]+$/).max(4096),
  expires_in: z.number().int().positive().max(28800),
  refresh_token_expires_in: z.number().int().positive().max(15897600),
  token_type: z.literal('bearer'),
});
export function githubOAuthAdapter(options: {
  clientId: string; clientSecret: string; callbackUri: string;
  boundary?: { tokenHttp: ProviderHttp; apiHttp: (token: string, basic: boolean) => ProviderHttp };
}): OAuthAdapter {
  if (!/^[A-Za-z0-9_.-]{1,100}$/.test(options.clientId) || !options.clientSecret || !URL.canParse(options.callbackUri)) throw new Error('Invalid GitHub OAuth configuration');
  const callback = new URL(options.callbackUri);
  if (callback.protocol !== 'https:' || callback.pathname !== '/v1/oauth/callback/github' || callback.search || callback.hash || callback.username || callback.password) throw new Error('GitHub callback requires fixed HTTPS URI');
  const api = (token: string, basic = false) => options.boundary?.apiHttp(token, basic) ?? boundedHttp({
    base: 'https://api.github.com', allowedHosts: ['api.github.com'], token: basic ? '' : token,
    headers: {
      Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': githubManifest.apiVersion,
      ...(basic ? { Authorization: `Basic ${Buffer.from(`${options.clientId}:${options.clientSecret}`).toString('base64')}` } : {}),
    },
  });
  async function tokenRequest(parameters: Record<string, string>): Promise<ProviderTokens> {
    const http = options.boundary?.tokenHttp ?? boundedHttp({ base: 'https://github.com', allowedHosts: ['github.com'], token: '' });
    const result = await http.request({ method: 'POST', path: '/login/oauth/access_token', safeRead: false, body: { client_id: options.clientId, client_secret: options.clientSecret, ...parameters } });
    const error = z.object({ error: z.string() }).safeParse(result.data);
    if (error.success) throw new AppError('RECONNECT_REQUIRED', 'GitHub authorization expired or denied. Reconnect the account.', 403);
    const parsed = tokenSchema.safeParse(result.data);
    if (!parsed.success) throw new AppError('RECONNECT_REQUIRED', 'An expiring GitHub App user token is required. Enable token expiration and reconnect.', 403);
    return { accessToken: parsed.data.access_token, refreshToken: parsed.data.refresh_token, expiresAt: Date.now() + parsed.data.expires_in * 1000, refreshExpiresAt: Date.now() + parsed.data.refresh_token_expires_in * 1000 };
  }
  return {
    provider: 'github', source: 'live', installationRequired: false, revocationScope: 'token',
    authorizationUrl(input) {
      if (input.callbackUri !== options.callbackUri || !/^[A-Za-z0-9_-]{43}$/.test(input.state) || !/^[A-Za-z0-9_-]{43}$/.test(input.challenge)) throw new AppError('INVALID_INPUT', 'Invalid OAuth initiation.');
      const url = new URL('https://github.com/login/oauth/authorize');
      url.search = new URLSearchParams({ client_id: options.clientId, redirect_uri: options.callbackUri, state: input.state, scope: 'offline_access', prompt: 'select_account', code_challenge: input.challenge, code_challenge_method: 'S256' }).toString();
      return url.toString();
    },
    async exchange(input) {
      if (input.callbackUri !== options.callbackUri || !/^[A-Za-z0-9_-]{43,128}$/.test(input.verifier) || !/^[A-Za-z0-9_.-]{1,512}$/.test(input.code)) throw new AppError('INVALID_INPUT', 'Invalid OAuth callback.');
      return tokenRequest({ code: input.code, code_verifier: input.verifier, redirect_uri: options.callbackUri });
    },
    async identify(tokens, installationId) {
      return identifyGithub({ http: api(tokens.accessToken), requestId: randomUUID(), installationId, permissions: [] });
    },
    async refresh(tokens) {
      if (tokens.refreshExpiresAt === null || tokens.refreshExpiresAt <= Date.now()) throw new AppError('RECONNECT_REQUIRED', 'GitHub refresh authorization expired or lacks a verified expiry. Reconnect.', 403);
      return tokenRequest({ grant_type: 'refresh_token', refresh_token: tokens.refreshToken });
    },
    async revoke(tokens) {
      await api('', true).request({ method: 'DELETE', path: `/applications/${options.clientId}/token`, body: { access_token: tokens.accessToken }, safeRead: false });
      // Token-specific revocation only; never revoke all grants shared by other project connections.
      return 'revoked';
    },
  };
}
