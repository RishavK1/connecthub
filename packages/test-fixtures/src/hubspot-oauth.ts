import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';
import { hubspotOAuthScopes } from '../../integrations/src/hubspot-oauth.ts';
export async function startHubspotOAuthFixture(mode: string) {
  if (mode !== 'local') throw new Error('HubSpot OAuth fixture forbidden outside local mode');
  const codes = new Map<string, string>();
  const refreshTokens = new Set<string>();
  const accessTokens = new Set<string>();
  const calls: { path: string; grantType: string }[] = [];
  let failure = '';
  let omitRefresh = false;
  let rotateRefresh = false;
  let active = true;
  let client = 'fixture-client';
  let user = 456;
  let scopes: string[] = [...hubspotOAuthScopes];
  const server = createServer(async (req, res) => {
    res.setHeader('Content-Type', 'application/json');
    const url = new URL(req.url || '/', 'http://fixture');
    if (req.method !== 'POST' || url.search || !['/oauth/2026-09/token', '/oauth/2026-09/token/introspect'].includes(url.pathname)) { res.writeHead(404).end('{}'); return; }
    const chunks: Buffer[] = []; let size = 0;
    for await (const chunk of req) { size += chunk.length; if (size > 262144) { res.writeHead(413).end('{}'); return; } chunks.push(chunk); }
    if (req.headers['content-type'] !== 'application/x-www-form-urlencoded') { res.writeHead(400).end('{}'); return; }
    const form = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
    calls.push({ path: url.pathname, grantType: form.get('grant_type') || '' });
    if (form.get('client_id') !== 'fixture-client' || form.get('client_secret') !== 'fixture-secret') { res.writeHead(401).end('{"error":"invalid_client"}'); return; }
    if (failure) { res.writeHead(400).end(JSON.stringify({ error: failure, error_description: 'must-not-return secret' })); return; }
    if (url.pathname.endsWith('/introspect')) {
      if (form.get('token_type_hint') !== 'access_token' || !accessTokens.has(form.get('token') || '')) { res.end('{"active":false}'); return; }
      res.end(JSON.stringify({ active, hub_id: 123, user_id: user, client_id: client, scopes, token_use: 'access_token', token: 'must-not-return' })); return;
    }
    const refreshing = form.get('grant_type') === 'refresh_token';
    if (refreshing) {
      if (!refreshTokens.has(form.get('refresh_token') || '')) { res.writeHead(400).end('{"error":"invalid_grant"}'); return; }
      if (rotateRefresh) refreshTokens.delete(form.get('refresh_token') || '');
    } else {
      const code = form.get('code') || '';
      const callback = codes.get(code); codes.delete(code);
      if (form.get('grant_type') !== 'authorization_code' || !callback || callback !== form.get('redirect_uri')) { res.writeHead(400).end('{"error":"invalid_grant"}'); return; }
    }
    const access = randomBytes(32).toString('base64url'); accessTokens.add(access);
    const response: Record<string, unknown> = { access_token: access, token_type: 'bearer', expires_in: 1800, scopes, hub_id: 123 };
    if (!omitRefresh && (!refreshing || rotateRefresh)) {
      const refresh = randomBytes(32).toString('base64url'); refreshTokens.add(refresh); response.refresh_token = refresh;
    }
    res.end(JSON.stringify(response));
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Fixture failed');
  return { origin: `http://127.0.0.1:${address.port}`, calls,
    issueCode(authorizationUrl: string) { const code = randomBytes(24).toString('hex'); codes.set(code, new URL(authorizationUrl).searchParams.get('redirect_uri') || ''); return code; },
    setError(value: string) { failure = value; }, setOmitRefresh(value: boolean) { omitRefresh = value; },
    setRotateRefresh(value: boolean) { rotateRefresh = value; }, setActive(value: boolean) { active = value; },
    setClient(value: string) { client = value; }, setUser(value: number) { user = value; }, setScopes(value: string[]) { scopes = value; },
    close: () => new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve())),
  };
}
