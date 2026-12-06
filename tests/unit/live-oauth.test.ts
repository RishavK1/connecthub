import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildLiveOAuthBindings, providerHttpFor } from '../../apps/api/src/modules/oauth/live.ts';
import type { HttpOptions } from '../../packages/integration-core/src/http.ts';
import { sheetsManifest, sheetsTools } from '../../packages/integrations/src/sheets.ts';
const base = {
  APP_MODE: 'live-test' as const, API_ORIGIN: 'https://api.example.test',
  GITHUB_APP_CLIENT_ID: '', GITHUB_APP_CLIENT_SECRET: '',
  NOTION_CLIENT_ID: '', NOTION_CLIENT_SECRET: '', NOTION_VERIFIED_CAPABILITIES: '',
  LINEAR_CLIENT_ID: '', LINEAR_CLIENT_SECRET: '', SLACK_CLIENT_ID: '', SLACK_CLIENT_SECRET: '',
  GOOGLE_CLIENT_ID: '', GOOGLE_CLIENT_SECRET: '', HUBSPOT_CLIENT_ID: '', HUBSPOT_CLIENT_SECRET: '',
};
const configured = {
  ...base,
  GITHUB_APP_CLIENT_ID: 'github-client', GITHUB_APP_CLIENT_SECRET: 'github-secret-value',
  NOTION_CLIENT_ID: 'notion-client', NOTION_CLIENT_SECRET: 'notion-secret-value', NOTION_VERIFIED_CAPABILITIES: 'content:read,content:insert',
  LINEAR_CLIENT_ID: 'linear-client', LINEAR_CLIENT_SECRET: 'linear-secret-value',
  SLACK_CLIENT_ID: 'slack-client', SLACK_CLIENT_SECRET: 'slack-secret-value',
  GOOGLE_CLIENT_ID: 'google-client', GOOGLE_CLIENT_SECRET: 'google-secret-value',
  HUBSPOT_CLIENT_ID: 'hubspot-client', HUBSPOT_CLIENT_SECRET: 'hubspot-secret-value',
};
test('live OAuth bindings fail closed in local mode, with no credentials, or with partial credential pairs', () => {
  assert.throws(() => buildLiveOAuthBindings({ ...base, APP_MODE: 'local' }));
  assert.deepEqual(buildLiveOAuthBindings(base), []);
  assert.throws(() => buildLiveOAuthBindings({ ...base, LINEAR_CLIENT_ID: 'only-id' }), /configured together/);
  assert.throws(() => buildLiveOAuthBindings({ ...base, NOTION_CLIENT_ID: 'id', NOTION_CLIENT_SECRET: 'secret' }), /attested/);
  assert.throws(() => buildLiveOAuthBindings({ ...configured, NOTION_VERIFIED_CAPABILITIES: 'unknown:permission' }));
});
test('live OAuth bindings construct only fixed-host live adapters and never expose client secrets in authorization URLs', () => {
  const bindings = buildLiveOAuthBindings(configured);
  assert.deepEqual(bindings.map(binding => binding.adapter.provider).sort(), ['calendar', 'github', 'gmail', 'hubspot', 'linear', 'notion', 'sheets', 'slack']);
  const secrets = ['github-secret-value', 'notion-secret-value', 'linear-secret-value', 'slack-secret-value', 'google-secret-value', 'hubspot-secret-value'];
  const state = 's'.repeat(43); const challenge = 'c'.repeat(43);
  // Reviewed provider contracts without a documented PKCE parameter. These
  // adapters must not silently pretend to enforce PKCE.
  const withoutPkce = new Set(['notion', 'hubspot']);
  for (const binding of bindings) {
    const { adapter } = binding;
    assert.equal(adapter.source, 'live');
    const url = new URL(adapter.authorizationUrl({ state, challenge, callbackUri: `https://api.example.test/v1/oauth/callback/${adapter.provider}` }));
    assert.equal(url.protocol, 'https:');
    assert.equal(url.searchParams.get('state'), state);
    if (withoutPkce.has(adapter.provider)) {
      assert.equal(url.searchParams.get('code_challenge'), null);
      assert.equal(url.searchParams.get('code_challenge_method'), null);
    } else {
      assert.equal(url.searchParams.get('code_challenge'), challenge);
      assert.equal(url.searchParams.get('code_challenge_method'), 'S256');
    }
    assert.ok(url.searchParams.get('redirect_uri')?.endsWith(`/v1/oauth/callback/${adapter.provider}`));
    for (const secret of secrets) assert.ok(!url.toString().includes(secret));
  }
});
test('provider HTTP mapping pins the documented host, token and version header with the caller deadline', () => {
  const seen: HttpOptions[] = [];
  const fake = (options: HttpOptions) => { seen.push(options); return { request: async () => ({ data: {}, headers: {} }) }; };
  providerHttpFor('github', 'token-value', 12345, fake);
  providerHttpFor('notion', 'token-value', 12345, fake);
  providerHttpFor('linear', 'token-value', 12345, fake);
  providerHttpFor('slack', 'token-value', 12345, fake);
  providerHttpFor('calendar', 'token-value', 12345, fake);
  providerHttpFor('sheets', 'token-value', 12345, fake);
  providerHttpFor('gmail', 'token-value', 12345, fake);
  providerHttpFor('hubspot', 'token-value', 12345, fake);
  assert.deepEqual(seen.map(options => options.base), [
    'https://api.github.com', 'https://api.notion.com', 'https://api.linear.app', 'https://slack.com',
    'https://www.googleapis.com', 'https://sheets.googleapis.com', 'https://gmail.googleapis.com', 'https://api.hubapi.com',
  ]);
  for (const options of seen) { assert.equal(options.token, 'token-value'); assert.equal(options.deadline, 12345); }
  assert.equal(seen[0]?.headers?.['X-GitHub-Api-Version'], '2026-03-10');
  assert.equal(seen[1]?.headers?.['Notion-Version'], '2026-12-01');
});

test('composed Google OAuth binding dispatches a Sheets read to the manifest host and bounded v4 path', async () => {
  let host = '';
  let path = '';
  const binding = buildLiveOAuthBindings(configured, options => ({ async request(input) {
    host = new URL(options.base).hostname;
    path = input.path;
    assert.deepEqual(options.allowedHosts, [...sheetsManifest.allowedHosts]);
    assert.equal(options.token, 'synthetic-access-token');
    assert.equal(input.safeRead, true);
    return { data: { spreadsheetId: 'fixture_spreadsheet_123', properties: { title: 'Fixture' }, sheets: [] }, headers: {} };
  } })).find(item => item.adapter.provider === 'sheets')!;
  const tool = sheetsTools.find(item => item.slug === 'sheets_get_spreadsheet')!;
  const result = await tool.execute({ http: binding.providerHttp('synthetic-access-token', Date.now() + 15000),
    requestId: 'fixture-request', installationId: 0, permissions: [...sheetsManifest.permissions] }, tool.example);
  assert.equal(host, 'sheets.googleapis.com');
  assert.equal(new URL(path, `https://${host}`).pathname, '/v4/spreadsheets/fixture_spreadsheet_123');
  assert.equal(result.requestId, 'fixture-request');
});
