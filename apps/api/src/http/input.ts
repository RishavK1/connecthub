import type { IncomingMessage } from 'node:http';
import { AppError } from '../../../../packages/contracts/src/index.ts';

export function decodeJson(bytes: Buffer, contentType: string | undefined): unknown {
  if (!bytes.length) return {};
  if (!contentType || !/^application\/json(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?\s*$/i.test(contentType)) {
    throw new AppError('INVALID_INPUT', 'UTF-8 JSON content type required.', 415);
  }
  try {
    // Reject malformed UTF-8 instead of silently replacing bytes in security-sensitive values.
    const value: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    const pending: { value: unknown; depth: number }[] = [{ value, depth: 0 }];
    let nodes = 0;
    while (pending.length) {
      const item = pending.pop()!;
      if (item.depth > 20 || ++nodes > 10_000) throw new Error('Input structure too large');
      if (item.value && typeof item.value === 'object') {
        for (const [key, child] of Object.entries(item.value)) {
          if (['__proto__', 'prototype', 'constructor'].includes(key)) throw new Error('Prohibited key');
          pending.push({ value: child, depth: item.depth + 1 });
        }
      }
    }
    return value;
  } catch { throw new AppError('INVALID_INPUT', 'Invalid JSON.', 400); }
}

export async function readRawBody(req: IncomingMessage) {
  if (req.headers['content-encoding'] && req.headers['content-encoding'] !== 'identity') {
    throw new AppError('INVALID_INPUT', 'Compressed request bodies are not supported.', 415);
  }
  const chunks: Buffer[] = [];
  let length = 0;
  if (Number(req.headers['content-length'] ?? 0) > 262_144) throw new AppError('INVALID_INPUT', 'Input exceeds 256 KiB.', 413);
  for await (const chunk of req) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    length += bytes.length;
    if (length > 262_144) throw new AppError('INVALID_INPUT', 'Input exceeds 256 KiB.', 413);
    chunks.push(bytes);
  }
  return Buffer.concat(chunks);
}
export async function readBody(req: IncomingMessage) {
  return decodeJson(await readRawBody(req), req.headers['content-type']);
}

export function inspectRequest(req: IncomingMessage, apiOrigin: string, localFixture = false) {
  for (const name of ['authorization', 'host', 'origin', 'content-type', 'x-razorpay-signature', 'x-razorpay-event-id']) {
    if (req.rawHeaders.filter((_, index) => index % 2 === 0 && req.rawHeaders[index]?.toLowerCase() === name).length > 1) {
      throw new AppError(name === 'authorization' ? 'UNAUTHENTICATED' : 'INVALID_INPUT', 'Conflicting request headers.', name === 'authorization' ? 401 : 400);
    }
  }
  const host = req.headers.host ?? '';
  if (!host || /[\\/@?#\s]/.test(host)) throw new AppError('FORBIDDEN', 'Host not allowed.', 403);
  let hostname: string;
  try { hostname = new URL(`http://${host}`).hostname; }
  catch { throw new AppError('FORBIDDEN', 'Host not allowed.', 403); }
  const canonical = new URL(apiOrigin);
  const localNames = ['localhost', '127.0.0.1', '[::1]'];
  const allowed = localFixture || localNames.includes(canonical.hostname)
    ? localNames.includes(hostname)
    : host.toLowerCase() === canonical.host.toLowerCase();
  if (!allowed) throw new AppError('FORBIDDEN', 'Host not allowed.', 403);
  const target = req.url ?? '/';
  const path = target.split('?')[0]!;
  if (!target.startsWith('/') || target.startsWith('//') || /[\\#\x00-\x20]/.test(target) ||
      /%(?:2e|2f|5c|00)/i.test(path) || path.split('/').some(part => part === '.' || part === '..')) {
    throw new AppError('INVALID_INPUT', 'Invalid request target.');
  }
  const url = new URL(target, apiOrigin);
  for (const name of url.searchParams.keys()) {
    if (['token', 'api_key', 'key', 'authorization', 'access_token', 'refresh_token', 'client_secret'].includes(name.toLowerCase())) {
      throw new AppError('INVALID_INPUT', 'Credentials in URLs are forbidden.');
    }
    if (url.searchParams.getAll(name).length !== 1) throw new AppError('INVALID_INPUT', 'Duplicate query parameters are not accepted.');
  }
  return url;
}
