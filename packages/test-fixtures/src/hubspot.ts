import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';
import { hubspotPermissions } from '../../integrations/src/hubspot.ts';
export async function startHubspotFixture(mode: string) {
  if (mode !== 'local') throw new Error('HubSpot fixture forbidden outside local mode');
  const token = randomBytes(32).toString('base64url');
  const calls: { method: string; path: string; contentType: string | undefined }[] = [];
  let failure = 0;
  const contact = { id: '101', archived: false, properties: { email: 'fixture@example.test', firstname: 'Fixture', lastname: 'Contact', phone: '+10000000000', internal_secret: 'must-not-return' } };
  const company = { id: '201', archived: false, properties: { name: 'Fixture company', domain: 'example.test', internal_secret: 'must-not-return' } };
  const server = createServer(async (req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.headers.authorization !== `Bearer ${token}`) { res.writeHead(401).end('{}'); return; }
    const url = new URL(req.url || '/', 'http://fixture');
    calls.push({ method: req.method || '', path: url.pathname, contentType: req.headers['content-type'] });
    if (failure) { res.writeHead(failure).end('{}'); return; }
    if (req.method === 'GET' && url.pathname === '/crm/v3/objects/contacts') res.end(JSON.stringify({ results: [contact], paging: { next: { after: '102', link: 'https://evil.example/must-not-follow' } } }));
    else if (req.method === 'GET' && url.pathname === '/crm/v3/objects/companies') res.end(JSON.stringify({ results: [company] }));
    else if (req.method === 'GET' && url.pathname === '/crm/v3/objects/contacts/101') res.end(JSON.stringify(contact));
    else if (req.method === 'GET' && url.pathname === '/crm/v3/objects/companies/201') res.end(JSON.stringify(company));
    else if (['POST', 'PATCH'].includes(req.method || '')) {
      const chunks: Buffer[] = []; let bytes = 0;
      for await (const chunk of req) { bytes += chunk.length; if (bytes > 262144) { res.writeHead(413).end('{}'); return; } chunks.push(chunk); }
      const input = Buffer.concat(chunks).toString('utf8');
      if (url.pathname === '/oauth/2026-09/token/introspect' && req.method === 'POST') {
        const form = new URLSearchParams(input);
        if (req.headers['content-type'] !== 'application/x-www-form-urlencoded' || form.get('client_id') !== 'fixture-client' ||
            form.get('client_secret') !== 'fixture-secret' || form.get('token') !== token || form.get('token_type_hint') !== 'access_token') { res.writeHead(401).end('{}'); return; }
        res.end(JSON.stringify({ active: true, hub_id: 123, user_id: 456, client_id: 'fixture-client', scopes: hubspotPermissions, token_use: 'access_token', token: 'must-not-return' }));
        return;
      }
      let body;
      try { body = JSON.parse(input); } catch { res.writeHead(400).end('{}'); return; }
      if (url.pathname === '/crm/v3/objects/contacts' && req.method === 'POST' && body.properties?.email && Array.isArray(body.associations) && body.associations.length === 0) res.writeHead(201).end(JSON.stringify({ ...contact, properties: { ...contact.properties, ...body.properties } }));
      else if (url.pathname === '/crm/v3/objects/contacts/101' && req.method === 'PATCH' && body.properties && !body.properties.email) res.end(JSON.stringify({ ...contact, properties: { ...contact.properties, ...body.properties } }));
      else res.writeHead(400).end('{}');
    } else res.writeHead(404).end('{}');
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Fixture failed');
  return { origin: `http://127.0.0.1:${address.port}`, token, calls, setFailure(status: number) { failure = status; },
    close: () => new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve())),
  };
}
