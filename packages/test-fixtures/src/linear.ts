import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';
import { linearDocuments } from '../../integrations/src/linear.ts';
export async function startLinearFixture(mode: string) {
  if (mode !== 'local') throw new Error('Linear fixture forbidden outside local mode');
  const token = randomBytes(32).toString('base64url');
  const calls: { method: string; path: string; operation: string }[] = [];
  let failure = 0;
  let graphqlFailure = false;
  const server = createServer(async (req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.headers.authorization !== `Bearer ${token}` || req.url !== '/graphql' || req.method !== 'POST') { res.writeHead(401).end('{}'); return; }
    const chunks: Buffer[] = []; let size = 0;
    for await (const chunk of req) { size += chunk.length; if (size > 262144) { res.writeHead(413).end('{}'); return; } chunks.push(chunk); }
    let body;
    try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { res.writeHead(400).end('{}'); return; }
    const operation = Object.entries(linearDocuments).find(([, document]) => document === body.query)?.[0];
    if (!operation) { res.writeHead(400).end('{"errors":[{"message":"unrecognized query"}]}'); return; }
    calls.push({ method: 'POST', path: '/graphql', operation });
    if (failure) { res.writeHead(failure).end('{}'); return; }
    if (graphqlFailure) { res.end('{"data":{"partial":"never return partial data"},"errors":[{"message":"sensitive provider error"}]}'); return; }
    const id = '12345678-1234-4234-8234-123456789abc';
    const issue = { id, title: body.variables?.input?.title || 'Fixture issue', description: 'Local fixture only.' };
    const collection = (nodes: unknown[]) => ({ nodes, pageInfo: { hasNextPage: false, endCursor: null } });
    const data = operation === 'viewer' ? { viewer: { id, name: 'Linear local fixture' } } :
      operation === 'teams' ? { teams: collection([{ id, name: 'Fixture team' }]) } :
      operation === 'projects' ? { projects: collection([{ id, name: 'Fixture project' }]) } :
      operation === 'issues' ? { team: { issues: collection([issue]) } } :
      operation === 'issue' ? { issue } :
      operation === 'createIssue' ? { issueCreate: { success: true, issue } } :
      { commentCreate: { success: true, comment: { id, body: body.variables?.input?.body } } };
    res.end(JSON.stringify({ data }));
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Fixture failed');
  return { origin: `http://127.0.0.1:${address.port}`, token, calls, setFailure(status: number) { failure = status; }, setGraphqlFailure(value: boolean) { graphqlFailure = value; }, close: () => new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve())) };
}
