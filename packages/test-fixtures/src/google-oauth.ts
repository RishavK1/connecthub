import { createServer } from 'node:http';
import { createHash, randomBytes } from 'node:crypto';
type Grant = { scopes: string[]; sub: string; email: string };
export async function startGoogleOAuthFixture(mode: string) {
  if (mode !== 'local') throw new Error('Google OAuth fixture forbidden outside local mode');
  const codes = new Map<string, { challenge: string; callback: string; grant: Grant }>();
  const access = new Map<string, Grant>();
  const refresh = new Map<string, Grant>();
  const calls: { method: string; path: string; grantType?: string }[] = [];
  let oauthError = '';
  let omitExchangeRefresh = false;
  let omitRefreshScope = true;
  let rotateRefresh = false;
  let refreshExpiry: number | undefined;
  let refreshedScopes: string[] | undefined;
  let currentSub: string | undefined;
  const server = createServer(async (req, res) => {
    res.setHeader('Content-Type', 'application/json');
    const path = new URL(req.url || '/', 'http://fixture').pathname;
    const call: { method: string; path: string; grantType?: string } = { method: req.method || '', path };
    calls.push(call);
    if (req.method === 'POST' && ['/token', '/revoke'].includes(path)) {
      const chunks: Buffer[] = []; let size = 0;
      for await (const chunk of req) { size += chunk.length; if (size > 262144) { res.writeHead(413).end('{}'); return; } chunks.push(chunk); }
      if (req.headers['content-type'] !== 'application/x-www-form-urlencoded') { res.writeHead(400).end('{}'); return; }
      const form = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
      if (path === '/revoke') {
        if (!refresh.has(form.get('token') || '')) { res.writeHead(400).end('{"error":"invalid_token"}'); return; }
        access.clear(); refresh.clear();
        res.removeHeader('Content-Type');
        res.writeHead(200, { 'Content-Length': '0' }).end(); return;
      }
      call.grantType = form.get('grant_type') || '';
      if (oauthError) { res.writeHead(400).end(JSON.stringify({ error: oauthError, error_description: 'must-not-return fixture secret' })); return; }
      if (form.get('client_id') !== 'fixture-client.apps.googleusercontent.com' || form.get('client_secret') !== 'fixture-secret') {
        res.writeHead(401).end('{"error":"invalid_client"}'); return;
      }
      const isRefresh = form.get('grant_type') === 'refresh_token';
      let grant: Grant | undefined;
      if (isRefresh) {
        grant = refresh.get(form.get('refresh_token') || '');
        if (grant) grant = { ...grant, scopes: refreshedScopes ?? grant.scopes };
        if (rotateRefresh) refresh.delete(form.get('refresh_token') || '');
      } else if (form.get('grant_type') === 'authorization_code') {
        const code = form.get('code') || '';
        const stored = codes.get(code); codes.delete(code);
        if (stored && stored.callback === form.get('redirect_uri') &&
          stored.challenge === createHash('sha256').update(form.get('code_verifier') || '').digest('base64url')) grant = stored.grant;
      }
      if (!grant) { res.writeHead(400).end('{"error":"invalid_grant"}'); return; }
      const accessToken = `ya29.${randomBytes(24).toString('base64url')}`;
      access.set(accessToken, grant);
      const response: Record<string, unknown> = { access_token: accessToken, token_type: 'Bearer', expires_in: 3600 };
      if (!isRefresh || !omitRefreshScope) response.scope = grant.scopes.join(' ');
      if ((!isRefresh && !omitExchangeRefresh) || (isRefresh && rotateRefresh)) {
        const refreshToken = `1//${randomBytes(24).toString('base64url')}`;
        refresh.set(refreshToken, grant);
        response.refresh_token = refreshToken;
      }
      if (refreshExpiry !== undefined) response.refresh_token_expires_in = refreshExpiry;
      res.end(JSON.stringify(response)); return;
    }
    const token = (req.headers.authorization || '').replace(/^Bearer /, '');
    const grant = access.get(token);
    if (!grant) { res.writeHead(401).end('{}'); return; }
    if (req.method === 'GET' && path === '/v1/userinfo') res.end(JSON.stringify({ sub: currentSub ?? grant.sub, name: 'Google OAuth local fixture', token: 'must-not-return' }));
    else if (req.method === 'GET' && path === '/gmail/v1/users/me/profile') res.end(JSON.stringify({ emailAddress: grant.email }));
    else res.writeHead(404).end('{}');
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Fixture failed');
  return {
    origin: `http://127.0.0.1:${address.port}`, calls,
    issueCode(authorizationUrl: string, scopes?: string[]) {
      const url = new URL(authorizationUrl);
      const code = `4/${randomBytes(24).toString('base64url')}`;
      codes.set(code, { challenge: url.searchParams.get('code_challenge') || '', callback: url.searchParams.get('redirect_uri') || '',
        grant: { scopes: scopes ?? (url.searchParams.get('scope') || '').split(' '), sub: 'google-immutable-sub-123', email: 'fixture@example.test' } });
      return code;
    },
    setOAuthError(value: string) { oauthError = value; },
    setOmitExchangeRefresh(value: boolean) { omitExchangeRefresh = value; },
    setRefreshScopeOmitted(value: boolean) { omitRefreshScope = value; },
    setRotateRefresh(value: boolean) { rotateRefresh = value; },
    setRefreshExpiry(value: number | undefined) { refreshExpiry = value; },
    setRefreshedScopes(value: string[] | undefined) { refreshedScopes = value; },
    setIdentity(value: string | undefined) { currentSub = value; },
    close: () => new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve())),
  };
}
