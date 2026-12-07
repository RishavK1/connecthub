import { lookup } from 'node:dns/promises';
import { request as httpsRequest } from 'node:https';
import { request as httpRequest } from 'node:http';
import { BlockList, isIP } from 'node:net';
import { setTimeout as delay } from 'node:timers/promises';
import type { ProviderHttp, ProviderRequest } from './index.ts';
import { AppError } from '../../contracts/src/index.ts';

const blocked = new BlockList();
for (const [net, bits] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4]] as const) blocked.addSubnet(net, bits, 'ipv4');
for (const [net, bits] of [['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['3fff::', 20]] as const) blocked.addSubnet(net, bits, 'ipv6');
export function isPublicAddress(address: string) {
  const family = isIP(address);
  if (family === 4) return !blocked.check(address, 'ipv4');
  // Deliberately narrower than all possible public IPv6 allocations.
  return family === 6 && /^[23][0-9a-f]{0,3}:/i.test(address) && !blocked.check(address, 'ipv6');
}
export type HttpOptions = {
  base: string; allowedHosts: readonly string[]; token: string; headers?: Record<string, string>;
  fixture?: { mode: 'local'; exactOrigin: string };
  deadline?: number; maxBytes?: number;
  // Trusted OAuth factories only; never accepted from a tool argument.
  oauthErrorResponses?: boolean;
  // Trusted Clerk access-token verifier: distinguish bad user tokens from
  // invalid backend credentials/outages without exposing provider diagnostics.
  clerkTokenVerification?: boolean;
  allowEmptySuccess?: boolean;
};
export function retryDelay(value: string | undefined, now = Date.now()) {
  if (value === undefined) return 100;
  if (/^\d+$/.test(value)) return Number(value) * 1000;
  const instant = Date.parse(value);
  return Number.isFinite(instant) ? Math.max(0, instant - now) : 100;
}
export function boundedHttp(options: HttpOptions): ProviderHttp {
  const base = new URL(options.base);
  const fixture = options.fixture;
  if (base.username || base.password || base.search || base.hash || base.pathname !== '/') throw new AppError('FORBIDDEN', 'Invalid provider origin.', 403);
  if (fixture) {
    if (fixture.mode !== 'local' || base.origin !== fixture.exactOrigin || base.protocol !== 'http:' || base.hostname !== '127.0.0.1') throw new AppError('FORBIDDEN', 'Invalid fixture origin.', 403);
  } else if (base.protocol !== 'https:' || (base.port && base.port !== '443') || !options.allowedHosts.includes(base.hostname)) {
    throw new AppError('FORBIDDEN', 'Provider host not allowed.', 403);
  }
  const maxBytes = Math.min(options.maxBytes ?? 1_048_576, 1_048_576);
  const one = async (input: ProviderRequest, deadline: number) => {
    if (input.ifMatch !== undefined && !/^"[\x21\x23-\x7e]{1,254}"$/.test(input.ifMatch)) throw new AppError('INVALID_INPUT', 'Invalid provider version.');
    if (!input.path.startsWith('/') || input.path.startsWith('//') || input.path.includes('\\') || /(?:%2f|%5c|%2e|[\x00-\x20#])/i.test(input.path) ||
        input.path.split('?')[0]!.split('/').some(part => part === '.' || part === '..')) throw new AppError('INVALID_INPUT', 'Invalid provider path.');
    const url = new URL(input.path, base);
    if (url.origin !== base.origin || url.pathname.split('/').some(part => part === '.' || part === '..')) throw new AppError('FORBIDDEN', 'Provider path not allowed.', 403);
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw new AppError('PROVIDER_ERROR', 'Provider deadline exceeded.', 502);
    if (input.form && (input.body !== undefined || Object.entries(input.form).some(([key, value]) => typeof value !== 'string' || key.length > 100 || value.length > 16384) || Object.keys(input.form).length > 20)) {
      throw new AppError('INVALID_INPUT', 'Invalid provider form.');
    }
    const body = input.form ? Buffer.from(new URLSearchParams(input.form).toString()) : input.body === undefined ? undefined : Buffer.from(JSON.stringify(input.body));
    if (body && body.length > 262_144) throw new AppError('INVALID_INPUT', 'Provider input too large.');
    const dnsTimer = new AbortController();
    const addresses = fixture ? [{ address: '127.0.0.1', family: 4 }] : await Promise.race([
      lookup(base.hostname, { all: true, verbatim: true }),
      delay(Math.max(1, deadline - Date.now()), undefined, { signal: dnsTimer.signal }).then(() => {
        throw new AppError('PROVIDER_ERROR', 'Provider DNS deadline exceeded.', 502);
      }),
    ]).catch(error => {
      if (error instanceof AppError) throw error;
      throw new AppError('PROVIDER_ERROR', 'Provider DNS unavailable.', 502);
    }).finally(() => dnsTimer.abort());
    if (!addresses.length || (!fixture && addresses.some(value => !isPublicAddress(value.address)))) throw new AppError('FORBIDDEN', 'Provider resolved to a prohibited address.', 403);
    // Fixed addresses are passed through a custom lookup: DNS cannot rebind between check and connect.
    return new Promise<{ status: number; data: unknown; headers: Record<string, string | undefined> }>((resolve, reject) => {
      const request = (fixture ? httpRequest : httpsRequest)(url, {
        method: input.method, signal: AbortSignal.timeout(Math.max(1, deadline - Date.now())),
        headers: { Accept: 'application/json', 'Accept-Encoding': 'identity', ...(options.token ? { Authorization: `Bearer ${options.token}` } : {}), 'User-Agent': 'ConnectHub/0.1', ...options.headers, ...(input.ifMatch ? { 'If-Match': input.ifMatch } : {}), ...(body ? { 'Content-Type': input.form ? 'application/x-www-form-urlencoded' : 'application/json', 'Content-Length': body.length } : {}) },
        lookup: (_hostname, lookupOptions, callback) => {
          const selected = addresses[0]!;
          if (typeof lookupOptions === 'object' && lookupOptions.all) callback(null, addresses);
          else callback(null, selected.address, selected.family);
        },
      }, response => {
        // Never follow redirects or decompress attacker-controlled content.
        const status = response.statusCode ?? 502;
        if (status === 204) {
          response.resume();
          resolve({ status, data: null, headers: {} });
          return;
        }
        if (status >= 300 && status < 400) { response.destroy(); reject(new AppError('PROVIDER_ERROR', 'Provider redirect refused.', 502)); return; }
        if ((response.headers['content-encoding'] && response.headers['content-encoding'] !== 'identity') ||
            Number(response.headers['content-length'] ?? 0) > maxBytes ||
            (!response.headers['content-type']?.includes('json') && !(options.allowEmptySuccess && !response.headers['content-type']))) {
          response.destroy(); reject(new AppError('PROVIDER_ERROR', 'Provider response type or size not allowed.', 502)); return;
        }
        let length = 0;
        const chunks: Buffer[] = [];
        response.on('data', (chunk: Buffer) => {
          length += chunk.length;
          if (length > maxBytes) response.destroy(new Error('Response limit'));
          else chunks.push(chunk);
        });
        response.on('error', () => reject(new AppError('PROVIDER_ERROR', 'Provider response interrupted or too large.', 502)));
        response.on('end', () => {
          try {
            if (!length && options.allowEmptySuccess && status >= 200 && status < 300) {
              resolve({ status, data: null, headers: {} }); return;
            }
            const data: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));
            resolve({ status, data, headers: { 'retry-after': typeof response.headers['retry-after'] === 'string' ? response.headers['retry-after'] : undefined } });
          } catch { reject(new AppError('PROVIDER_ERROR', 'Provider returned invalid JSON.', 502)); }
        });
      });
      request.on('error', () => reject(new AppError('PROVIDER_ERROR', 'Provider unavailable or deadline exceeded. Write outcome may be unknown; do not blindly retry.', 502)));
      if (body) request.write(body);
      request.end();
    });
  };
  return {
    async request(input) {
      // A reusable client is not an invocation. Start its default budget when
      // the request begins, and share that budget across DNS, I/O and retry.
      // Explicit invocation deadlines remain absolute and never renew.
      const deadline = options.deadline ?? Date.now() + 15_000;
      let response = await one(input, deadline);
      if (input.safeRead && input.method === 'GET' && [429, 500, 502, 503, 504].includes(response.status)) {
        const after = response.headers['retry-after'];
        const wait = retryDelay(after);
        if (Date.now() + wait + 100 < deadline) { await delay(wait); response = await one(input, deadline); }
      }
      if (options.oauthErrorResponses && [400, 401].includes(response.status)) {
        const data = response.data;
        const code = data && typeof data === 'object' ?
          ('error' in data ? data.error : 'object' in data && data.object === 'error' && 'code' in data ? data.code : undefined) : undefined;
        if (typeof code === 'string' && /^[a-z_]{1,80}$/.test(code)) {
          // Provider descriptions can contain secrets. Only pass the bounded
          // protocol error code to the trusted OAuth adapter.
          return { data: { error: code }, headers: {} };
        }
      }
      if (options.clerkTokenVerification && [400, 404].includes(response.status)) throw new AppError('UNAUTHENTICATED', 'OAuth access token invalid.', 401);
      if (options.clerkTokenVerification && [401, 403].includes(response.status)) throw new AppError('UNAVAILABLE', 'Authorization verification service unavailable.', 503);
      if (response.status === 401) throw new AppError('RECONNECT_REQUIRED', 'Provider credential expired or revoked. Reconnect the account.', 403);
      if (response.status === 403) throw new AppError('PERMISSION_REQUIRED', 'Provider denied this request. Check the installation, membership and permissions.', 403);
      if (response.status === 429) throw new AppError('RATE_LIMITED', 'Provider rate limit reached. Wait before retrying; writes are never automatically replayed.', 429);
      if ([409, 412].includes(response.status)) throw new AppError('CONFLICT', 'Provider data changed. Read the latest version and review before submitting a new write.', 409);
      if (response.status < 200 || response.status >= 300) throw new AppError('PROVIDER_ERROR', 'Provider request failed. Check access and retry guidance.', 502);
      return { data: response.data, headers: response.headers };
    },
  };
}
