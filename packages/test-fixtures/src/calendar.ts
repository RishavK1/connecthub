import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';

export async function startCalendarFixture(mode: string) {
  if (mode !== 'local') throw new Error('Calendar fixture forbidden outside local mode');
  const token = `ya29.fixture.${randomBytes(32).toString('hex')}`;
  const calls: { method: string; path: string; ifMatch: string | undefined }[] = [];
  let failure = 0;
  let version = 1;
  let summary = 'Fixture event';
  let freebusyError = false;
  const calendar = { id: 'fixture@example.test', summary: 'Calendar local fixture', primary: true, accessRole: 'owner', timeZone: 'UTC', secret: 'must-not-return' };
  const event = () => ({ id: 'abc123def', etag: `"fixture-v${version}"`, status: 'confirmed', summary,
    start: { dateTime: '2026-12-10T10:00:00Z' }, end: { dateTime: '2026-12-10T11:00:00Z' }, secret: 'must-not-return' });
  const server = createServer(async (req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.headers.authorization !== `Bearer ${token}`) { res.writeHead(401).end('{}'); return; }
    const url = new URL(req.url || '/', 'http://fixture');
    calls.push({ method: req.method || '', path: url.pathname, ifMatch: req.headers['if-match'] as string | undefined });
    if (failure) { res.writeHead(failure).end('{}'); return; }
    const root = '/calendar/v3';
    const events = `${root}/calendars/primary/events`;
    if (req.method === 'GET' && url.pathname === `${root}/users/me/calendarList/primary`) res.end(JSON.stringify(calendar));
    else if (req.method === 'GET' && url.pathname === `${root}/users/me/calendarList` && Number(url.searchParams.get('maxResults')) <= 100) res.end(JSON.stringify({ items: [calendar] }));
    else if (req.method === 'GET' && url.pathname === events && url.searchParams.get('timeMin') && url.searchParams.get('timeMax')) res.end(JSON.stringify({ items: [event()] }));
    else if (req.method === 'GET' && url.pathname === `${events}/abc123def`) res.end(JSON.stringify(event()));
    else if (['POST', 'PATCH'].includes(req.method || '')) {
      const chunks: Buffer[] = []; let bytes = 0;
      for await (const chunk of req) { bytes += chunk.length; if (bytes > 262144) { res.writeHead(413).end('{}'); return; } chunks.push(chunk); }
      let body;
      try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { res.writeHead(400).end('{}'); return; }
      if (url.pathname === `${root}/freeBusy` && req.method === 'POST' && body.items?.length <= 20 && body.calendarExpansionMax === 20) {
        res.end(JSON.stringify({ calendars: Object.fromEntries(body.items.map((item: { id: string }) => [item.id, {
          busy: [], ...(freebusyError ? { errors: [{ domain: 'global', reason: 'notFound' }] } : {}),
        }])) }));
      } else if (url.pathname === events && req.method === 'POST' && url.searchParams.get('sendUpdates') === 'none' && body.start?.dateTime && body.end?.dateTime && body.summary && !body.attendees) {
        res.writeHead(201).end(JSON.stringify({ ...event(), summary: body.summary, start: body.start, end: body.end }));
      } else if (url.pathname === `${events}/abc123def` && req.method === 'PATCH' && url.searchParams.get('sendUpdates') === 'none') {
        if (req.headers['if-match'] !== `"fixture-v${version}"`) { res.writeHead(412).end('{}'); return; }
        if (body.summary !== undefined) summary = body.summary;
        version++;
        res.end(JSON.stringify(event()));
      } else res.writeHead(400).end('{}');
    } else res.writeHead(404).end('{}');
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Fixture failed');
  return { origin: `http://127.0.0.1:${address.port}`, token, calls, setFailure(status: number) { failure = status; },
    setFreebusyError(enabled: boolean) { freebusyError = enabled; },
    close: () => new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve())),
  };
}
