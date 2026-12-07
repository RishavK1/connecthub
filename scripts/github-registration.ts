import { randomBytes, timingSafeEqual } from 'node:crypto';
import { createServer } from 'node:http';
import { writeFile } from 'node:fs/promises';
function registration(value: unknown): { client_id: string; client_secret: string } {
  if (!value || typeof value !== 'object' || !('client_id' in value) || !('client_secret' in value) ||
      typeof value.client_id !== 'string' || !/^[A-Za-z0-9_.-]{1,100}$/.test(value.client_id) ||
      typeof value.client_secret !== 'string' || !/^[A-Za-z0-9_-]{20,200}$/.test(value.client_secret)) throw new Error('Invalid registration response');
  return { client_id: value.client_id, client_secret: value.client_secret };
}
function origin(value: string) {
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.origin !== value || url.username || url.password) throw new Error('Canonical HTTPS origin required');
  return url.origin;
}
const escapeHtml = (value: string) => value.replace(/[&<>"']/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]!);

// Owner-only setup utility. This is separate from the product's user OAuth callback.
export async function startGithubRegistration(options: {
  webOrigin: string; apiOrigin: string; output: string;
  exchange?: (code: string) => Promise<unknown>;
}) {
  const webOrigin = origin(options.webOrigin), apiOrigin = origin(options.apiOrigin);
  const state = randomBytes(32).toString('base64url');
  const deadline = Date.now() + 10 * 60_000;
  let consumed = false;
  let localOrigin = '';
  let finish!: (status: 'saved' | 'failed' | 'expired' | 'stopped') => void;
  const done = new Promise<'saved' | 'failed' | 'expired' | 'stopped'>(resolve => { finish = resolve; });
  const exchange = options.exchange ?? exchangeGithubManifest;
  const server = createServer(async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'none'; form-action https://github.com; frame-ancestors 'none'; base-uri 'none'");
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    if (req.method !== 'GET' || req.headers.host !== new URL(localOrigin).host || (req.url?.length ?? 0) > 2048) {
      res.writeHead(400).end('Invalid request.'); return;
    }
    const url = new URL(req.url!, localOrigin);
    if (url.pathname === `/register/${state}` && !url.search && !consumed && Date.now() < deadline) {
      const manifest = {
        name: 'ConnectHub Development', url: webOrigin,
        redirect_url: `${localOrigin}/callback`,
        callback_urls: [`${apiOrigin}/v1/oauth/callback/github`],
        public: false, request_oauth_on_install: false,
        default_permissions: { metadata: 'read', issues: 'read' }, default_events: [],
        hook_attributes: { active: false, url: `${apiOrigin}/v1/github/events` },
      };
      res.end(`<title>ConnectHub GitHub registration</title><h1>Register a private development GitHub App</h1><p>Read metadata and issues only. No repository contents, writes or event delivery. Review and create the app on GitHub. Installation and product connection happen separately.</p><form action="https://github.com/settings/apps/new?state=${state}" method="post"><input type="hidden" name="manifest" value="${escapeHtml(JSON.stringify(manifest))}"><button>Review registration on GitHub</button></form>`);
      return;
    }
    const supplied = url.searchParams.get('state') ?? '';
    const code = url.searchParams.get('code') ?? '';
    if (url.origin !== localOrigin || url.pathname !== '/callback' || consumed || Date.now() >= deadline ||
        url.searchParams.getAll('state').length !== 1 || url.searchParams.getAll('code').length !== 1 ||
        [...url.searchParams.keys()].some(key => key !== 'state' && key !== 'code') ||
        !/^[A-Za-z0-9_-]{43}$/.test(supplied) || !timingSafeEqual(Buffer.from(supplied), Buffer.from(state)) ||
        !/^[A-Za-z0-9_-]{20,200}$/.test(code)) {
      res.writeHead(400).end('Registration callback rejected. Restart setup if expired.'); return;
    }
    consumed = true;
    try {
      const result = registration(await exchange(code));
      await writeFile(options.output, `# GitHub App platform credentials. Keep private; never commit.\nGITHUB_APP_CLIENT_ID=${result.client_id}\nGITHUB_APP_CLIENT_SECRET=${result.client_secret}\n`, { flag: 'wx', mode: 0o600 });
      res.end('<title>Registration saved</title><p>App credentials saved locally. Nothing was deployed or connected. Return to ConnectHub setup. Enable expiring user tokens in GitHub settings and install on only your selected test repository. The generated, unused app private key is not retained; remove it in GitHub settings.</p>');
      finish('saved');
    } catch {
      res.writeHead(503).end('Registration could not be saved. No existing file was replaced. Check GitHub App settings to recover or rotate the client secret locally; do not share it in chat.');
      finish('failed');
    }
  });
  server.requestTimeout = 10_000;
  server.headersTimeout = 10_000;
  server.maxHeadersCount = 20;
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Loopback setup unavailable');
  localOrigin = `http://127.0.0.1:${address.port}`;
  const timer = setTimeout(() => { finish('expired'); server.close(); }, 10 * 60_000);
  return {
    url: `${localOrigin}/register/${state}`, done,
    close() { clearTimeout(timer); server.close(); finish('stopped'); },
  };
}

async function exchangeGithubManifest(code: string): Promise<unknown> {
  const response = await fetch(`https://api.github.com/app-manifests/${code}/conversions`, {
    method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10_000),
    headers: { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2026-03-10' },
  });
  if (!response.ok || !response.body) { await response.body?.cancel(); throw new Error('Registration exchange failed'); }
  const chunks: Uint8Array[] = [];
  let size = 0;
  const reader = response.body.getReader();
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > 65536) throw new Error('Registration response exceeded limit');
      chunks.push(value);
    }
  } finally { await reader.cancel(); }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}
