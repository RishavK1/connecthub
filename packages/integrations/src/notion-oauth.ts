import { z } from 'zod';
import { AppError } from '../../contracts/src/index.ts';
import { boundedHttp } from '../../integration-core/src/http.ts';
import type { ProviderHttp } from '../../integration-core/src/index.ts';
import type { OAuthAdapter, ProviderTokens } from '../../integration-core/src/oauth.ts';
import { identifyNotion, notionManifest } from './notion.ts';

const tokenSchema = z.object({
  access_token: z.string().min(1).max(16384), token_type: z.literal('bearer'),
  refresh_token: z.string().min(1).max(16384), bot_id: z.uuid(), workspace_id: z.uuid(),
  expires_in: z.number().int().min(61).max(86400).optional(),
});
function checkError(raw: unknown) {
  // The current OpenAPI uses code; the authorization guide also documents error.
  const parsed = z.object({ error: z.string().max(100).optional(), code: z.string().max(100).optional() }).safeParse(raw);
  const code = parsed.success ? parsed.data.error ?? parsed.data.code : undefined;
  if (!code) return;
  if (['invalid_grant', 'access_denied', 'unauthorized'].includes(code)) throw new AppError('RECONNECT_REQUIRED', 'Notion authorization expired, was denied or revoked. Reconnect.', 403);
  throw new AppError('UNAVAILABLE', 'Notion OAuth configuration or authorization is unsupported.', 503);
}
export function notionOAuthAdapter(options: {
  clientId: string; clientSecret: string; callbackUri: string;
  // Trusted configuration attested against the actual Notion app settings.
  // /users/me does not prove capabilities; never take these from callback input.
  verifiedCapabilities: readonly ('content:read' | 'content:insert')[];
  boundary?: { oauthHttp: () => ProviderHttp; apiHttp: (token: string) => ProviderHttp };
}): OAuthAdapter {
  if (!/^[A-Za-z0-9_.-]{1,256}$/.test(options.clientId) || !options.clientSecret || options.clientSecret.length > 4096 || !URL.canParse(options.callbackUri) ||
      !options.verifiedCapabilities.length || options.verifiedCapabilities.some(value => !(notionManifest.permissions as readonly string[]).includes(value))) throw new Error('Invalid or unverified Notion OAuth configuration');
  const capabilities = [...new Set(options.verifiedCapabilities)];
  const callback = new URL(options.callbackUri);
  if (callback.protocol !== 'https:' || callback.pathname !== '/v1/oauth/callback/notion' || callback.username || callback.password || callback.port || callback.search || callback.hash) throw new Error('Notion callback requires a fixed HTTPS URI');
  const oauth = () => options.boundary?.oauthHttp() ?? boundedHttp({
    base: 'https://api.notion.com', allowedHosts: ['api.notion.com'], token: '', oauthErrorResponses: true,
    headers: { 'Notion-Version': notionManifest.apiVersion, Authorization: `Basic ${Buffer.from(`${options.clientId}:${options.clientSecret}`).toString('base64')}` },
  });
  const api = (token: string) => options.boundary?.apiHttp(token) ?? boundedHttp({
    base: 'https://api.notion.com', allowedHosts: ['api.notion.com'], token, headers: { 'Notion-Version': notionManifest.apiVersion },
  });
  async function tokenRequest(body: Record<string, string>, previous?: ProviderTokens): Promise<ProviderTokens> {
    const raw = (await oauth().request({ method: 'POST', path: '/v1/oauth/token', body, safeRead: false })).data;
    checkError(raw);
    const parsed = tokenSchema.safeParse(raw);
    if (!parsed.success) throw new AppError('RECONNECT_REQUIRED', 'Notion did not return a complete authorization and refresh token pair. Reconnect.', 403);
    const value = parsed.data;
    if (previous?.providerReference && previous.providerReference !== value.bot_id) throw new AppError('RECONNECT_REQUIRED', 'Notion bot identity changed during refresh.', 403);
    return { accessToken: value.access_token, refreshToken: value.refresh_token,
      // Public authorization responses do not currently guarantee expires_in.
      expiresAt: value.expires_in === undefined ? null : Date.now() + value.expires_in * 1000,
      refreshExpiresAt: null, providerReference: value.bot_id, grantedScopes: capabilities };
  }
  return {
    provider: 'notion', source: 'live', installationRequired: false, revocationScope: 'grant',
    authorizationUrl(input) {
      if (input.callbackUri !== options.callbackUri || !/^[A-Za-z0-9_-]{43}$/.test(input.state)) throw new AppError('INVALID_INPUT', 'Invalid Notion authorization initiation.');
      const url = new URL('https://api.notion.com/v1/oauth/authorize');
      // The reviewed Notion confidential-client contract does not expose PKCE.
      url.search = new URLSearchParams({ client_id: options.clientId, redirect_uri: options.callbackUri, response_type: 'code', owner: 'user', state: input.state }).toString();
      return url.toString();
    },
    async exchange(input) {
      if (input.callbackUri !== options.callbackUri || !/^[A-Za-z0-9_.-]{1,512}$/.test(input.code)) throw new AppError('INVALID_INPUT', 'Invalid Notion OAuth callback.');
      return tokenRequest({ grant_type: 'authorization_code', code: input.code, redirect_uri: options.callbackUri });
    },
    async identify(tokens) {
      const identity = await identifyNotion(api(tokens.accessToken));
      if (identity.reference !== tokens.providerReference) throw new AppError('RECONNECT_REQUIRED', 'Notion bot does not match the authorized connection.', 403);
      const permissions = capabilities.filter(value => tokens.grantedScopes?.includes(value));
      if (!permissions.length) throw new AppError('RECONNECT_REQUIRED', 'Verified Notion capabilities are missing.', 403);
      return { ...identity, label: identity.label ?? identity.reference, permissions };
    },
    async refresh(tokens) {
      return tokenRequest({ grant_type: 'refresh_token', refresh_token: tokens.refreshToken }, tokens);
    },
    async revoke(tokens) {
      const raw = (await oauth().request({ method: 'POST', path: '/v1/oauth/revoke', body: { token: tokens.accessToken }, safeRead: false })).data;
      checkError(raw);
      if (!z.object({ request_id: z.uuid().optional() }).safeParse(raw).success) throw new AppError('PROVIDER_ERROR', 'Notion revocation could not be confirmed.', 502);
      return 'revoked';
    },
  };
}
