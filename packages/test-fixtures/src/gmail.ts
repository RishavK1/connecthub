import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';
export async function startGmailFixture(mode: string) {
  if (mode !== 'local') throw new Error('Gmail fixture forbidden outside local mode');
  const token = `ya29.fixture.${randomBytes(32).toString('hex')}`;
  const calls: { method: string; path: string; mime?: string }[] = [];
  let failure = 0;
  const message = { id: 'abc123', threadId: 'def456', snippet: 'Local fixture snippet', labelIds: ['INBOX'],
    payload: { headers: [{ name: 'From', value: 'sender@example.test' }, { name: 'Subject', value: 'Fixture' }, { name: 'X-Internal', value: 'must-not-return' }], body: { data: 'must-not-return' } },
    raw: 'must-not-return' };
  const root = '/gmail/v1/users/me';
  const server = createServer(async (req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.headers.authorization !== `Bearer ${token}`) { res.writeHead(401).end('{}'); return; }
    const url = new URL(req.url || '/', 'http://fixture');
    const call: { method: string; path: string; mime?: string } = { method: req.method || '', path: url.pathname };
    calls.push(call);
    if (failure) { res.writeHead(failure).end('{}'); return; }
    if (req.method === 'GET' && url.pathname === `${root}/profile`) res.end(JSON.stringify({ emailAddress: 'sender@example.test', access_token: 'must-not-return' }));
    else if (req.method === 'GET' && url.pathname === `${root}/messages` && Number(url.searchParams.get('maxResults')) <= 100) res.end(JSON.stringify({ messages: [{ id: message.id, threadId: message.threadId }] }));
    else if (req.method === 'GET' && url.pathname === `${root}/threads` && Number(url.searchParams.get('maxResults')) <= 100) res.end(JSON.stringify({ threads: [{ id: message.threadId, snippet: message.snippet }] }));
    else if (req.method === 'GET' && url.pathname === `${root}/messages/abc123` && url.searchParams.get('format') === 'metadata') res.end(JSON.stringify(message));
    else if (req.method === 'GET' && url.pathname === `${root}/threads/def456` && url.searchParams.get('format') === 'metadata') res.end(JSON.stringify({ id: message.threadId, messages: [message] }));
    else if (req.method === 'POST' && [`${root}/drafts`, `${root}/messages/send`].includes(url.pathname)) {
      const chunks: Buffer[] = []; let bytes = 0;
      for await (const chunk of req) { bytes += chunk.length; if (bytes > 262144) { res.writeHead(413).end('{}'); return; } chunks.push(chunk); }
      let body;
      try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { res.writeHead(400).end('{}'); return; }
      const raw = url.pathname.endsWith('/drafts') ? body.message?.raw : body.raw;
      if (typeof raw !== 'string' || !/^[A-Za-z0-9_-]+$/.test(raw)) { res.writeHead(400).end('{}'); return; }
      call.mime = Buffer.from(raw, 'base64url').toString('utf8');
      const headers = call.mime.split('\r\n\r\n')[0]!;
      if (!headers.startsWith('From: sender@example.test\r\nTo: ') || /(?:^|\r\n)(?:Bcc|Cc|Reply-To):/i.test(headers) ||
          !headers.includes('Content-Transfer-Encoding: base64') || !headers.includes('Content-Type: text/plain; charset=UTF-8')) {
        res.writeHead(400).end('{}'); return;
      }
      const result = { id: message.id, threadId: message.threadId, raw: 'must-not-return' };
      res.end(JSON.stringify(url.pathname.endsWith('/drafts') ? { id: 'draft_fixture_1', message: result } : result));
    } else res.writeHead(404).end('{}');
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Fixture failed');
  return { origin: `http://127.0.0.1:${address.port}`, token, calls, setFailure(status: number) { failure = status; },
    close: () => new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve())),
  };
}
