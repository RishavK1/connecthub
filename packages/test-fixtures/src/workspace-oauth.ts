import { createServer } from 'node:http';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { slackOAuthScopes } from '../../integrations/src/slack-oauth.ts';
import { notionManifest } from '../../integrations/src/notion.ts';

// Local HTTP contracts only. No external requests, tokens in call metadata or
// successful fallback for a request that fails the actual protocol checks.
export async function startWorkspaceOAuthFixture(mode: string, provider: 'notion' | 'slack') {
  if (mode !== 'local') throw new Error('OAuth fixtures forbidden outside local mode');
  const codes = new Map<string, { callback: string; challenge: string }>();
  const access = new Set<string>();
  const refresh = new Set<string>();
  const calls: { path: string; grantType: string }[] = [];
  const botId = '12345678-1234-4234-8234-123456789abc';
  let error = '';
  let omitRefresh = false;
  let mismatch = false;
  let userToken = false;
  let enterprise = false;
  let scopes = [...slackOAuthScopes] as string[];
  let delayToken: (() => Promise<void>) | undefined;
  const basic = `Basic ${Buffer.from('fixture-client:fixture-secret').toString('base64')}`;
  const server = createServer(async (req, res) => {
    res.setHeader('Content-Type', 'application/json');
    const url = new URL(req.url || '/', 'http://fixture');
    const path = url.pathname;
    const oauthPath = provider === 'notion' ? '/v1/oauth/token' : '/api/oauth.v2.access';
    const revokePath = '/v1/oauth/revoke';
    const identityPath = provider === 'notion' ? '/v1/users/me' : '/api/auth.test';
    if (url.search || ![oauthPath, identityPath, ...(provider === 'notion' ? [revokePath] : [])].includes(path) ||
        (provider === 'notion' && req.headers['notion-version'] !== notionManifest.apiVersion)) { res.writeHead(400).end('{}'); return; }
    if (path === identityPath) {
      calls.push({ path, grantType: '' });
      if (!access.has((req.headers.authorization || '').replace(/^Bearer /, ''))) {
        if (provider === 'slack') res.end('{"ok":false,"error":"token_revoked"}');
        else res.writeHead(401).end('{}');
        return;
      }
      res.end(JSON.stringify(provider === 'notion' ? { object: 'user', id: mismatch ? randomUUID() : botId, type: 'bot', name: 'Notion OAuth fixture' } :
        { ok: true, team_id: mismatch ? 'T99999999' : 'T01234567', user_id: 'U01234567', bot_id: 'B01234567', team: 'Slack OAuth fixture', is_enterprise_install: false }));
      return;
    }
    if (req.method !== 'POST' || req.headers.authorization !== basic) { res.writeHead(401).end('{"error":"invalid_client"}'); return; }
    const chunks: Buffer[] = []; let size = 0;
    for await (const chunk of req) { size += chunk.length; if (size > 262144) { res.writeHead(413).end('{}'); return; } chunks.push(chunk); }
    let body: Record<string, string>;
    try {
      if (req.headers['content-type'] !== (provider === 'notion' ? 'application/json' : 'application/x-www-form-urlencoded')) throw new Error('Wrong content type');
      const text = Buffer.concat(chunks).toString('utf8');
      body = provider === 'notion' ? JSON.parse(text) : Object.fromEntries(new URLSearchParams(text));
    } catch { res.writeHead(400).end('{}'); return; }
    calls.push({ path, grantType: body.grant_type || '' });
    if (path === revokePath) {
      if (!access.delete(body.token || '')) { res.writeHead(400).end('{"error":"invalid_grant"}'); return; }
      res.end(JSON.stringify({ request_id: randomUUID() })); return;
    }
    if (error) {
      if (provider === 'notion') res.writeHead(400).end(JSON.stringify({ object: 'error', code: error, message: 'must-not-return secret' }));
      else res.end(JSON.stringify({ ok: false, error, message: 'must-not-return secret' }));
      return;
    }
    if (body.grant_type === 'refresh_token') {
      if (!refresh.delete(body.refresh_token || '')) {
        if (provider === 'notion') res.writeHead(400).end('{"error":"invalid_grant"}');
        else res.end('{"ok":false,"error":"invalid_refresh_token"}');
        return;
      }
    } else {
      const record = codes.get(body.code || ''); codes.delete(body.code || '');
      if (body.grant_type !== 'authorization_code' || !record || record.callback !== body.redirect_uri ||
        (provider === 'slack' && record.challenge !== createHash('sha256').update(body.code_verifier || '').digest('base64url'))) {
        if (provider === 'notion') res.writeHead(400).end('{"error":"invalid_grant"}');
        else res.end('{"ok":false,"error":"invalid_code_verifier"}');
        return;
      }
    }
    if (delayToken) await delayToken();
    const token = randomBytes(32).toString('base64url'); access.add(token);
    const next = randomBytes(32).toString('base64url'); refresh.add(next);
    res.end(JSON.stringify({
      access_token: token, ...(!omitRefresh ? { refresh_token: next } : {}),
      ...(provider === 'notion' ? { token_type: 'bearer', bot_id: botId, workspace_id: botId } :
        { ok: true, token_type: userToken ? 'user' : 'bot', scope: scopes.join(','), expires_in: 43200,
          team: { id: 'T01234567' }, bot_user_id: 'U01234567', is_enterprise_install: enterprise,
          authed_user: { access_token: 'user-token-must-not-persist', scope: 'admin' } }),
    }));
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Fixture failed');
  return { origin: `http://127.0.0.1:${address.port}`, calls,
    issueCode(authorizationUrl: string) { const url = new URL(authorizationUrl); const code = randomBytes(24).toString('hex');
      codes.set(code, { callback: url.searchParams.get('redirect_uri') || '', challenge: url.searchParams.get('code_challenge') || '' }); return code; },
    setError(value: string) { error = value; }, setOmitRefresh(value: boolean) { omitRefresh = value; },
    setIdentityMismatch(value: boolean) { mismatch = value; }, setUserToken(value: boolean) { userToken = value; },
    setEnterprise(value: boolean) { enterprise = value; }, setScopes(value: string[]) { scopes = value; },
    setTokenBarrier(value: (() => Promise<void>) | undefined) { delayToken = value; },
    expireAccessTokens() { access.clear(); },
    close: () => new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve())),
  };
}
