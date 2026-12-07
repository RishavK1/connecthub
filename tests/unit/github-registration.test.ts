import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, lstat, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { get } from 'node:http';
import { startGithubRegistration } from '../../scripts/github-registration.ts';

test('GitHub setup separates manifest and OAuth callbacks and stores only platform credentials privately', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'connecthub-registration-'));
  let exchanges = 0;
  const output = join(directory, '.env.github');
  const setup = await startGithubRegistration({ webOrigin: 'https://web.example.test', apiOrigin: 'https://api.example.test', output,
    exchange: async () => { exchanges++; return { client_id: 'Iv1.synthetic', client_secret: 'a'.repeat(40), pem: 'discarded-private-key', webhook_secret: 'discarded-webhook' }; },
  });
  try {
    const page = await fetch(setup.url);
    assert.equal(page.status, 200);
    assert.equal(page.headers.get('cache-control'), 'no-store');
    assert.match(page.headers.get('content-security-policy')!, /frame-ancestors 'none'/);
    const html = await page.text();
    assert.match(html, /&quot;issues&quot;:&quot;read&quot;/);
    assert.doesNotMatch(html, /&quot;write&quot;/);
    assert.match(html, /https:\/\/api.example.test\/v1\/oauth\/callback\/github/);
    const local = new URL(setup.url);
    const state = local.pathname.split('/').at(-1)!;
    const callback = new URL('/callback', local);
    callback.search = new URLSearchParams({ code: 'b'.repeat(40), state }).toString();
    assert.equal((await fetch(`${callback}&state=${state}`)).status, 400);
    assert.equal((await fetch(`${local.origin}/callback?code=${'b'.repeat(40)}&state=${'é'.repeat(43)}`)).status, 400);
    const invalidHost = await new Promise<number | undefined>((resolve, reject) => {
      get(callback, { headers: { Host: 'attacker.test' } }, response => { response.resume(); resolve(response.statusCode); }).on('error', reject);
    });
    assert.equal(invalidHost, 400);
    assert.equal(exchanges, 0);
    const saved = await fetch(callback);
    assert.equal(saved.status, 200);
    assert.equal(await setup.done, 'saved');
    assert.equal(exchanges, 1);
    assert.equal((await fetch(callback)).status, 400);
    assert.equal((await lstat(output)).mode & 0o777, 0o600);
    const content = await readFile(output, 'utf8');
    assert.match(content, /GITHUB_APP_CLIENT_ID=Iv1.synthetic/);
    assert.doesNotMatch(content, /discarded/);
    assert.doesNotMatch(await saved.text(), /Iv1.synthetic|aaaaa/);
  } finally { setup.close(); await rm(directory, { recursive: true, force: true }); }
});

test('GitHub setup preserves existing files and never returns exchange errors or secrets', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'connecthub-registration-'));
  const output = join(directory, '.env.github');
  await writeFile(output, 'preserve', { mode: 0o600 });
  const setup = await startGithubRegistration({ webOrigin: 'https://web.example.test', apiOrigin: 'https://api.example.test', output,
    exchange: async () => ({ client_id: 'synthetic', client_secret: 'a'.repeat(40) }),
  });
  try {
    const url = new URL(setup.url);
    const response = await fetch(`${url.origin}/callback?code=${'b'.repeat(40)}&state=${url.pathname.split('/').at(-1)}`);
    assert.equal(response.status, 503);
    assert.equal(await setup.done, 'failed');
    assert.equal(await readFile(output, 'utf8'), 'preserve');
    assert.doesNotMatch(await response.text(), /aaaaa|synthetic|EEXIST/);
  } finally { setup.close(); await rm(directory, { recursive: true, force: true }); }
});

test('GitHub setup rejects noncanonical and non-HTTPS product origins before listening', async () => {
  for (const value of ['http://localhost:3000', 'https://user:pass@example.test', 'https://example.test/path', 'https://example.test/']) {
    await assert.rejects(() => startGithubRegistration({ webOrigin: value, apiOrigin: 'https://api.example.test', output: 'unused' }));
  }
});
