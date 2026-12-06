import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';
export async function startSlackFixture(mode: string) {
  if (mode !== 'local') throw new Error('Slack fixture forbidden outside local mode');
  const token = `xoxb-${randomBytes(32).toString('hex')}`;
  const calls: { method: string; path: string }[] = [];
  let failure = 0; let slackError = '';
  const server = createServer(async (req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.headers.authorization !== `Bearer ${token}`) { res.writeHead(401).end('{}'); return; }
    const url = new URL(req.url || '/', 'http://fixture');
    calls.push({ method: req.method || '', path: url.pathname });
    if (failure) { res.writeHead(failure).end('{}'); return; }
    if (slackError) { res.end(JSON.stringify({ ok: false, error: slackError })); return; }
    const channel = { id: 'C012AB3CD', name: 'fixture-channel', is_private: false, is_member: true, is_archived: false };
    const message = { ts: '1482960137.003543', text: 'Fixture message only.', user: 'U012AB3CD' };
    if (url.pathname === '/api/auth.test' && req.method === 'POST') res.end(JSON.stringify({ ok: true, team_id: 'T012AB3CD', user_id: 'U012AB3CD', bot_id: 'B012AB3CD', team: 'Slack local fixture' }));
    else if (url.pathname === '/api/conversations.list' && req.method === 'GET' && url.searchParams.get('types') === 'public_channel' && Number(url.searchParams.get('limit')) <= 15) res.end(JSON.stringify({ ok: true, channels: [channel], response_metadata: { next_cursor: '' } }));
    else if (url.searchParams.get('channel') !== channel.id && req.method === 'GET') res.end('{"ok":false,"error":"channel_not_found"}');
    else if (url.pathname === '/api/conversations.info' && req.method === 'GET') res.end(JSON.stringify({ ok: true, channel }));
    else if (['/api/conversations.history', '/api/conversations.replies'].includes(url.pathname) && req.method === 'GET') res.end(JSON.stringify({ ok: true, messages: [message], has_more: false, response_metadata: { next_cursor: '' } }));
    else if (url.pathname === '/api/chat.postMessage' && req.method === 'POST') {
      const chunks: Buffer[] = []; let size = 0;
      for await (const chunk of req) { size += chunk.length; if (size > 16384) { res.writeHead(413).end('{}'); return; } chunks.push(chunk); }
      let body;
      try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { res.writeHead(400).end('{}'); return; }
      if (body.channel !== channel.id || typeof body.text !== 'string' || body.text.length > 4000 || body.mrkdwn !== false || body.unfurl_links !== false || body.reply_broadcast === true) res.end('{"ok":false,"error":"invalid_arguments"}');
      else res.end(JSON.stringify({ ok: true, channel: channel.id, ts: message.ts, message: { text: body.text } }));
    } else res.writeHead(404).end('{}');
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const address = server.address(); if (!address || typeof address === 'string') throw new Error('Fixture failed');
  return { origin: `http://127.0.0.1:${address.port}`, token, calls, setFailure(status: number) { failure = status; }, setSlackError(error: string) { slackError = error; }, close: () => new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve())) };
}
