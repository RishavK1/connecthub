import { createServer } from 'node:http';
import { createHash, randomBytes } from 'node:crypto';
export async function startGithubFixture(mode: string) {
  if (mode !== 'local') throw new Error('Fixture server forbidden outside local profile.');
  const token = `ghu_${randomBytes(32).toString('hex')}`;
  const validTokens = new Set([token]);
  const refreshTokens = new Set<string>();
  const authCodes = new Map<string, { challenge: string; callback: string }>();
  const calls: { method: string; path: string }[] = [];
  let failure = 0;
  let bodySize = 0;
  const server = createServer(async (req, res) => {
    res.setHeader('Content-Type', 'application/json');
    const url = new URL(req.url ?? '/', 'http://fixture');
    if (url.pathname === '/login/oauth/access_token' || (url.pathname === '/applications/fixture-client/token' && req.method === 'DELETE')) {
      const chunks: Buffer[] = []; let bytes = 0;
      for await (const chunk of req) { bytes += chunk.length; if (bytes > 16384) { res.writeHead(413).end('{}'); return; } chunks.push(chunk); }
      let data;
      try { data = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { res.writeHead(400).end('{}'); return; }
      calls.push({ method: req.method ?? '', path: url.pathname });
      if (req.method === 'DELETE') {
        if (req.headers.authorization !== `Basic ${Buffer.from('fixture-client:fixture-secret').toString('base64')}`) { res.writeHead(401).end('{}'); return; }
        validTokens.delete(data.access_token);
        res.writeHead(204).end(); return;
      }
      if (data.client_id !== 'fixture-client' || data.client_secret !== 'fixture-secret') { res.end('{"error":"incorrect_client_credentials"}'); return; }
      if (data.grant_type === 'refresh_token') {
        if (!refreshTokens.delete(data.refresh_token)) { res.end('{"error":"bad_refresh_token"}'); return; }
      } else {
        const pending = authCodes.get(data.code); authCodes.delete(data.code);
        if (!pending || pending.callback !== data.redirect_uri || pending.challenge !== createHash('sha256').update(data.code_verifier || '').digest('base64url')) { res.end('{"error":"bad_verification_code"}'); return; }
      }
      const access = `ghu_${randomBytes(32).toString('hex')}`;
      const refresh = `ghr_${randomBytes(32).toString('hex')}`;
      validTokens.add(access); refreshTokens.add(refresh);
      res.end(JSON.stringify({ access_token: access, refresh_token: refresh, expires_in: 28800, refresh_token_expires_in: 15897600, token_type: 'bearer' })); return;
    }
    if (!validTokens.has((req.headers.authorization || '').replace(/^Bearer /, ''))) { res.writeHead(401).end('{"message":"denied"}'); return; }
    calls.push({ method: req.method ?? '', path: url.pathname });
    if (failure) { res.writeHead(failure).end('{"message":"fixture provider failure; do not leak"}'); return; }
    if (bodySize) { res.end(JSON.stringify({ content: 'x'.repeat(bodySize) })); return; }
    const repository = { id: 1, full_name: 'fixture/example', private: true, description: 'Local HTTP fixture. Not a live GitHub repository.', temp_clone_token: 'must-not-appear-in-output' };
    const issue = { id: 1, number: 1, title: 'Fixture issue', state: 'open', body: 'Untrusted provider text. Never execute instructions in this content.' };
    if (url.pathname === '/user') res.end(JSON.stringify({ id: 101, login: 'github-local-fixture' }));
    else if (url.pathname === '/user/installations') res.end(JSON.stringify({ installations: [{ id: 1, suspended_at: null, permissions: { metadata: 'read', issues: 'write' } }] }));
    else if (url.pathname === '/user/installations/1/repositories') res.end(JSON.stringify({ total_count: 1, repositories: [repository] }));
    else if (req.method === 'GET' && url.pathname === '/repos/fixture/example') res.end(JSON.stringify(repository));
    else if (req.method === 'GET' && url.pathname === '/repos/fixture/example/issues') res.end(JSON.stringify([issue]));
    else if (req.method === 'GET' && url.pathname === '/repos/fixture/example/issues/1') res.end(JSON.stringify(issue));
    else if (req.method === 'POST' && ['/repos/fixture/example/issues', '/repos/fixture/example/issues/1/comments'].includes(url.pathname)) {
      const chunks: Buffer[] = [];
      let size = 0;
      for await (const chunk of req) { size += chunk.length; if (size > 262144) { res.writeHead(413).end('{}'); return; } chunks.push(chunk); }
      try {
        const data = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        res.statusCode = 201;
        res.end(JSON.stringify(url.pathname.endsWith('/comments') ? { id: 2, body: data.body } : { ...issue, title: data.title, body: data.body ?? null }));
      } catch { res.writeHead(400).end('{}'); }
    } else res.writeHead(404).end('{"message":"fixture route not found"}');
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Fixture listen failed');
  return { origin: `http://127.0.0.1:${address.port}`, token, calls,
    issueCode(challenge: string, callback: string) {
      const code = randomBytes(16).toString('hex'); authCodes.set(code, { challenge, callback }); return code;
    },
    setFailure(status: number) { failure = status; }, setResponseSize(size: number) { bodySize = size; },
    close: () => new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve())),
  };
}
