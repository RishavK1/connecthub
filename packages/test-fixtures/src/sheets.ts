import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';
export async function startSheetsFixture(mode: string) {
  if (mode !== 'local') throw new Error('Sheets fixture forbidden outside local mode');
  const token = `ya29.fixture.${randomBytes(32).toString('hex')}`;
  const calls: { method: string; path: string; body?: unknown }[] = [];
  let failure = 0;
  const id = 'fixture_spreadsheet_123';
  const metadata = { spreadsheetId: id, properties: { title: 'Sheets local fixture', locale: 'en_US', timeZone: 'UTC' },
    sheets: [{ properties: { sheetId: 0, title: 'Sheet1', index: 0, sheetType: 'GRID', gridProperties: { rowCount: 100, columnCount: 10 } }, data: [{ secret: 'must-not-return' }] }],
    spreadsheetUrl: 'must-not-return' };
  const server = createServer(async (req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.headers.authorization !== `Bearer ${token}`) { res.writeHead(401).end('{}'); return; }
    const url = new URL(req.url || '/', 'http://fixture');
    const call: { method: string; path: string; body?: unknown } = { method: req.method || '', path: url.pathname };
    calls.push(call);
    if (failure) { res.writeHead(failure).end('{}'); return; }
    const root = `/v4/spreadsheets/${id}`;
    const valueRange = (range: string) => ({ range, majorDimension: 'ROWS', values: [['Fixture', 1]], secret: 'must-not-return' });
    if (req.method === 'GET' && url.pathname === '/v1/userinfo') res.end(JSON.stringify({ sub: 'google-fixture-subject', name: 'Sheets local fixture', access_token: 'must-not-return' }));
    else if (req.method === 'GET' && url.pathname === root && url.searchParams.get('includeGridData') === 'false' && url.searchParams.has('fields')) res.end(JSON.stringify(metadata));
    else if (req.method === 'GET' && url.pathname === `${root}/values:batchGet`) res.end(JSON.stringify({ spreadsheetId: id, valueRanges: url.searchParams.getAll('ranges').map(valueRange) }));
    else if (req.method === 'GET' && url.pathname.startsWith(`${root}/values/`) && url.searchParams.get('valueRenderOption') === 'UNFORMATTED_VALUE') res.end(JSON.stringify(valueRange(decodeURIComponent(url.pathname.slice(`${root}/values/`.length)))));
    else if (['POST', 'PUT'].includes(req.method || '') && url.pathname.startsWith(`${root}/values/`)) {
      const chunks: Buffer[] = []; let bytes = 0;
      for await (const chunk of req) { bytes += chunk.length; if (bytes > 262144) { res.writeHead(413).end('{}'); return; } chunks.push(chunk); }
      let body;
      try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { res.writeHead(400).end('{}'); return; }
      call.body = body;
      if (url.searchParams.get('valueInputOption') !== 'RAW' || url.searchParams.get('includeValuesInResponse') !== 'false' || body.majorDimension !== 'ROWS') { res.writeHead(400).end('{}'); return; }
      const result = { spreadsheetId: id, updatedRange: body.range, updatedRows: body.values.length, updatedColumns: body.values[0].length,
        updatedCells: body.values.reduce((sum: number, row: unknown[]) => sum + row.length, 0), updatedData: { secret: 'must-not-return' } };
      if (req.method === 'PUT' && !url.pathname.endsWith(':append')) res.end(JSON.stringify(result));
      else if (req.method === 'POST' && url.pathname.endsWith(':append') && url.searchParams.get('insertDataOption') === 'OVERWRITE') res.end(JSON.stringify({ spreadsheetId: id, tableRange: 'Sheet1!A1:B2', updates: result }));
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
