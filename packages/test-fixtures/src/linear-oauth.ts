import { createServer } from 'node:http';
import { randomBytes, createHash } from 'node:crypto';
import { linearDocuments } from '../../integrations/src/linear.ts';
import { linearOAuthScopes } from '../../integrations/src/linear-oauth.ts';
export async function startLinearOAuthFixture(mode: string) {
  if (mode !== 'local') throw new Error('Linear OAuth fixture forbidden outside local mode');
  const codes = new Map<string, { challenge: string; callback: string }>();
  const access = new Set<string>();
  const refresh = new Set<string>();
  const calls: { path: string; grantType: string }[] = [];
  let error = '';
  let scope: string | string[] = linearOAuthScopes.join(' ');
  let omitRefresh = false;
  const server = createServer(async (req, res) => {
    res.setHeader('Content-Type', 'application/json');
    const path = new URL(req.url || '/', 'http://fixture').pathname;
    const chunks: Buffer[] = []; let size = 0;
    for await (const chunk of req) { size += chunk.length; if (size > 262144) { res.writeHead(413).end('{}'); return; } chunks.push(chunk); }
    const text = Buffer.concat(chunks).toString('utf8');
    if (req.method !== 'POST') { res.writeHead(404).end('{}'); return; }
    if (path === '/graphql') {
      if (!access.has((req.headers.authorization || '').replace(/^Bearer /, ''))) { res.writeHead(401).end('{}'); return; }
      calls.push({ path, grantType: '' });
      let body;
      try { body = JSON.parse(text); } catch { res.writeHead(400).end('{}'); return; }
      if (body.query !== linearDocuments.viewer) { res.writeHead(400).end('{}'); return; }
      res.end(JSON.stringify({ data: { viewer: { id: '12345678-1234-4234-8234-123456789abc', name: 'Linear OAuth fixture' } } })); return;
    }
    if (req.headers['content-type'] !== 'application/x-www-form-urlencoded') { res.writeHead(400).end('{}'); return; }
    const form = new URLSearchParams(text);
    calls.push({ path, grantType: form.get('grant_type') || '' });
    if (path === '/oauth/revoke') {
      if (!refresh.delete(form.get('token') || '') || form.get('token_type_hint') !== 'refresh_token' || form.has('access_token') || form.has('refresh_token')) { res.writeHead(400).end('{}'); return; }
      access.clear();
      res.removeHeader('Content-Type'); res.writeHead(200, { 'Content-Length': '0' }).end(); return;
    }
    if (path !== '/oauth/token') { res.writeHead(404).end('{}'); return; }
    if (error) { res.writeHead(400).end(JSON.stringify({ error, error_description: 'must-not-return secret' })); return; }
    if (form.get('client_id') !== 'fixture-client' || form.get('client_secret') !== 'fixture-secret') { res.writeHead(401).end('{"error":"invalid_client"}'); return; }
    if (form.get('grant_type') === 'refresh_token') {
      if (!refresh.delete(form.get('refresh_token') || '')) { res.writeHead(400).end('{"error":"invalid_grant"}'); return; }
    } else {
      const code = form.get('code') || '';
      const record = codes.get(code); codes.delete(code);
      if (form.get('grant_type') !== 'authorization_code' || !record || record.callback !== form.get('redirect_uri') ||
          record.challenge !== createHash('sha256').update(form.get('code_verifier') || '').digest('base64url')) { res.writeHead(400).end('{"error":"invalid_grant"}'); return; }
    }
    const token = randomBytes(32).toString('hex'); access.add(token);
    const next = randomBytes(32).toString('hex'); refresh.add(next);
    res.end(JSON.stringify({ access_token: token, ...(!omitRefresh ? { refresh_token: next } : {}), expires_in: 86399, token_type: 'Bearer', scope }));
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Fixture failed');
  return { origin: `http://127.0.0.1:${address.port}`, calls,
    issueCode(authorizationUrl: string) { const url = new URL(authorizationUrl); const code = randomBytes(24).toString('hex');
      codes.set(code, { challenge: url.searchParams.get('code_challenge') || '', callback: url.searchParams.get('redirect_uri') || '' }); return code; },
    setError(value: string) { error = value; }, setScope(value: string | string[]) { scope = value; },
    setOmitRefresh(value: boolean) { omitRefresh = value; },
    close: () => new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve())),
  };
}
