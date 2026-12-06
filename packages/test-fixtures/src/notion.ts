import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';
export const notionFixtureId = '12345678-1234-4234-8234-123456789abc';
export async function startNotionFixture(mode: string) {
  if (mode !== 'local') throw new Error('Notion fixture forbidden outside local mode');
  const token = `ntn_${randomBytes(32).toString('hex')}`;
  const calls: { method: string; path: string }[] = [];
  let failure = 0;
  const server = createServer(async (req, res) => {
    res.setHeader('Content-Type', 'application/json');
    const path = new URL(req.url || '/', 'http://fixture').pathname;
    if (req.headers.authorization !== `Bearer ${token}`) { res.writeHead(401).end('{}'); return; }
    if (req.headers['notion-version'] !== '2026-12-01') { res.writeHead(400).end('{}'); return; }
    calls.push({ method: req.method || '', path });
    if (failure) { res.writeHead(failure).end('{"message":"fixture failure"}'); return; }
    const page = { object: 'page', id: notionFixtureId, in_trash: false, is_archived: false, internal_secret: 'must-not-return' };
    const block = { object: 'block', id: notionFixtureId, type: 'paragraph', has_children: false, paragraph: { rich_text: [{ plain_text: 'Local fixture content.' }] }, internal_secret: 'must-not-return' };
    const list = (results: unknown[]) => ({ results, has_more: false, next_cursor: null });
    if (req.method === 'GET' && path === '/v1/users/me') res.end(JSON.stringify({ object: 'user', id: notionFixtureId, type: 'bot', name: 'Notion local fixture' }));
    else if (req.method === 'GET' && path === `/v1/pages/${notionFixtureId}`) res.end(JSON.stringify(page));
    else if (req.method === 'GET' && path === `/v1/blocks/${notionFixtureId}`) res.end(JSON.stringify(block));
    else if (req.method === 'GET' && path === `/v1/blocks/${notionFixtureId}/children`) res.end(JSON.stringify(list([block])));
    else if (['POST', 'PATCH'].includes(req.method || '')) {
      const chunks: Buffer[] = []; let size = 0;
      for await (const chunk of req) { size += chunk.length; if (size > 262144) { res.writeHead(413).end('{}'); return; } chunks.push(chunk); }
      let body;
      try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { res.writeHead(400).end('{}'); return; }
      if (path === '/v1/search' && req.method === 'POST' && body.filter?.value === 'page' && body.page_size <= 100) res.end(JSON.stringify(list([page])));
      else if (path === '/v1/pages' && req.method === 'POST' && body.parent?.page_id === notionFixtureId && body.properties?.title?.title?.[0]?.text?.content) res.end(JSON.stringify(page));
      else if (path === `/v1/blocks/${notionFixtureId}/children` && req.method === 'PATCH' && body.children?.length <= 20) res.end(JSON.stringify(list(body.children.map(() => block))));
      else res.writeHead(400).end('{}');
    } else res.writeHead(404).end('{}');
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Fixture failed');
  return { origin: `http://127.0.0.1:${address.port}`, token, calls, setFailure(status: number) { failure = status; }, close: () => new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve())) };
}
