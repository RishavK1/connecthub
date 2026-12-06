import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { parseConfig } from '../../packages/config/src/index.ts';
import { createApplication } from '../../apps/api/src/app.ts';
import { provision } from '../../packages/database/src/provision.ts';
import { connectionService, type FixtureContext } from '../../apps/api/src/modules/connections/service.ts';
import { keyService } from '../../apps/api/src/modules/mcp/keys.ts';
import { policyService } from '../../apps/api/src/modules/mcp/policy.ts';
import { invocationService } from '../../apps/api/src/modules/usage/admission.ts';
import { implementedTools } from '../../packages/integrations/src/registry.ts';
import { startGithubFixture } from '../../packages/test-fixtures/src/github.ts';
import { startNotionFixture } from '../../packages/test-fixtures/src/notion.ts';
import { startLinearFixture } from '../../packages/test-fixtures/src/linear.ts';
import { startSlackFixture } from '../../packages/test-fixtures/src/slack.ts';
import { startCalendarFixture } from '../../packages/test-fixtures/src/calendar.ts';
import { startSheetsFixture } from '../../packages/test-fixtures/src/sheets.ts';
import { startGmailFixture } from '../../packages/test-fixtures/src/gmail.ts';
import { startHubspotFixture } from '../../packages/test-fixtures/src/hubspot.ts';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' || new URL(config.DATABASE_URL).port !== '15432') throw new Error('Local Compose database required');
const starters = { github: startGithubFixture, notion: startNotionFixture, linear: startLinearFixture, slack: startSlackFixture,
  calendar: startCalendarFixture, sheets: startSheetsFixture, gmail: startGmailFixture, hubspot: startHubspotFixture };
type Provider = keyof typeof starters;
for (const provider of Object.keys(starters) as Provider[]) test(`${provider} reconnect replaces stale fixture credential atomically, preserves ID/label/capacity and clears selected-account write consent`, async () => {
  const app = await createApplication(config);
  const replacement = await starters[provider]('local');
  try {
    const owner = await provision(app.db, `test:reconnect:${randomUUID()}`, 'Reconnect test');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
    const fixtures = { github: app.fixture, notion: app.notionFixture, linear: app.linearFixture, slack: app.slackFixture,
      calendar: app.calendarFixture, sheets: app.sheetsFixture, gmail: app.gmailFixture, hubspot: app.hubspotFixture };
    const service = (map: typeof fixtures) => connectionService(config, app.db, map.github, map.notion, map.linear, map.slack, map.calendar, map.sheets, map.gmail, map.hubspot);
    const old = service(fixtures);
    const account = await old.connectFixture(owner, project, 'Preserved label', provider);
    const previous = (await app.db.query('SELECT credential_id FROM connected_accounts WHERE id=$1', [account.id])).rows[0].credential_id;
    const tools = implementedTools.filter(tool => tool.toolkit === provider);
    const read = tools.find(tool => tool.risk === 'read')!;
    const write = tools.find(tool => tool.risk === 'write')!;
    const policy = policyService(app.db);
    await policy.update(owner, project, { toolkit: provider, mode: 'direct', enabledTools: [read.slug, write.slug], writeTools: [write.slug],
      confirmWriteRisk: true, acknowledgedAccounts: [{ toolkit: provider, accountId: account.id }] });
    const keys = keyService(app.db);
    const key = await keys.create(owner, project, { label: 'Reconnect key', allowWrite: true, expiresInDays: 1 });
    const principal = await keys.authenticate(key.key);
    const current = service({ ...fixtures, [provider]: replacement });
    const invocations = invocationService(app.db, app.redis, current);
    await assert.rejects(() => invocations.invoke(principal, read.slug, read.example), { code: 'RECONNECT_REQUIRED' });
    assert.equal((await app.db.query('SELECT status FROM connected_accounts WHERE id=$1', [account.id])).rows[0].status, 'needs_reauth');
    assert.equal((await current.reconnectFixture(owner, project, account.id)).id, account.id);
    const updated = (await app.db.query('SELECT credential_id,label,status FROM connected_accounts WHERE id=$1', [account.id])).rows[0];
    assert.notEqual(updated.credential_id, previous);
    assert.equal(updated.label, 'Preserved label');
    assert.equal(updated.status, 'active');
    assert.equal((await app.db.query('SELECT id FROM credentials WHERE id=$1', [previous])).rowCount, 0);
    assert.equal((await app.db.query('SELECT count(*)::int n FROM connected_accounts WHERE workspace_id=$1', [owner.workspaceId])).rows[0].n, 1);
    assert.equal((await app.db.query('SELECT count(*)::int n FROM credentials WHERE workspace_id=$1', [owner.workspaceId])).rows[0].n, 1);
    assert.ok((await policy.visible(principal)).every(tool => tool.risk === 'read'));
    assert.ok((await invocations.invoke(principal, read.slug, read.example)).data);
    await assert.rejects(() => invocations.invoke(principal, write.slug, write.example), { code: 'FORBIDDEN' });
    await current.disconnect(owner, project, account.id);
    await assert.rejects(() => current.reconnectFixture(owner, project, account.id), { code: 'NOT_FOUND' });
  } finally { await replacement.close(); await app.close(); }
});

test('disconnect during reconnect fences out the late credential save with no orphan; foreign tenant denied before provider request', async () => {
  const app = await createApplication(config);
  let release!: () => void;
  let entered!: () => void;
  const gate = new Promise<void>(resolve => { release = resolve; });
  const started = new Promise<void>(resolve => { entered = resolve; });
  let requests = 0;
  const server = createServer(async (req, res) => {
    requests++;
    res.setHeader('Content-Type', 'application/json');
    if (req.url === '/user') { entered(); await gate; res.end('{"id":101,"login":"github-local-fixture"}'); }
    else res.end('{"installations":[{"id":1,"suspended_at":null,"permissions":{"metadata":"read","issues":"write"}}]}');
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Fixture failed');
  const replacement: FixtureContext = { origin: `http://127.0.0.1:${address.port}`, token: 'fixture-replacement' };
  try {
    const owner = await provision(app.db, `test:reconnect-race:${randomUUID()}`, 'Reconnect race');
    const other = await provision(app.db, `test:reconnect-other:${randomUUID()}`, 'Other reconnect owner');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
    const original = connectionService(config, app.db, app.fixture);
    const account = await original.connectFixture(owner, project, 'Disconnect race');
    const reconnect = connectionService(config, app.db, replacement);
    await assert.rejects(() => reconnect.reconnectFixture(other, project, account.id), { code: 'NOT_FOUND' });
    assert.equal(requests, 0);
    const pending = reconnect.reconnectFixture(owner, project, account.id);
    const rejected = assert.rejects(pending, { code: 'CONFLICT' });
    await started;
    try { await original.disconnect(owner, project, account.id); } finally { release(); }
    await rejected;
    assert.equal((await app.db.query('SELECT status FROM connected_accounts WHERE id=$1', [account.id])).rows[0].status, 'revoked');
    assert.equal((await app.db.query('SELECT count(*)::int n FROM credentials WHERE workspace_id=$1', [owner.workspaceId])).rows[0].n, 0);
  } finally {
    release();
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    await app.close();
  }
});

test('nonselected reconnect works at account cap, preserves selected writes, never broadens scopes and keeps old credential on provider failure', async () => {
  const app = await createApplication(config);
  try {
    const owner = await provision(app.db, `test:reconnect-cap:${randomUUID()}`, 'Reconnect capacity');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
    const service = connectionService(config, app.db, app.fixture);
    const first = await service.connectFixture(owner, project, 'Selected account');
    const second = await service.connectFixture(owner, project, 'Nonselected account');
    for (let i = 0; i < 3; i++) await service.connectFixture(owner, project, `Capacity filler ${i}`);
    await assert.rejects(() => service.connectFixture(owner, project, 'Over cap'), { code: 'LIMIT_EXCEEDED' });
    const policies = policyService(app.db);
    await policies.update(owner, project, { toolkit: 'github', mode: 'direct', enabledTools: ['github_create_issue'], writeTools: ['github_create_issue'],
      confirmWriteRisk: true, acknowledgedAccountId: first.id });
    await app.db.query("UPDATE connected_accounts SET scopes='[\"metadata:read\"]'::jsonb WHERE id=$1 AND workspace_id=$2", [second.id, owner.workspaceId]);
    await service.reconnectFixture(owner, project, second.id);
    assert.deepEqual((await app.db.query('SELECT scopes FROM connected_accounts WHERE id=$1', [second.id])).rows[0].scopes, ['metadata:read']);
    assert.equal((await policies.get(owner, project)).policies.find(row => row.slug === 'github_create_issue')?.write_enabled, true);
    assert.equal((await app.db.query("SELECT count(*)::int n FROM connected_accounts WHERE workspace_id=$1 AND status='active'", [owner.workspaceId])).rows[0].n, 5);
    const previous = (await app.db.query('SELECT credential_id FROM connected_accounts WHERE id=$1', [second.id])).rows[0].credential_id;
    app.fixture.setFailure(503);
    await assert.rejects(() => service.reconnectFixture(owner, project, second.id), { code: 'PROVIDER_ERROR' });
    assert.equal((await app.db.query('SELECT credential_id FROM connected_accounts WHERE id=$1', [second.id])).rows[0].credential_id, previous);
    assert.equal((await app.db.query('SELECT count(*)::int n FROM credentials WHERE workspace_id=$1', [owner.workspaceId])).rows[0].n, 5);
  } finally { await app.close(); }
});

test('two simultaneous reconnects admit one credential replacement and fence the stale writer', { timeout: 10000 }, async () => {
  const app = await createApplication(config);
  let release!: () => void;
  let ready!: () => void;
  const gate = new Promise<void>(resolve => { release = resolve; });
  const entered = new Promise<void>(resolve => { ready = resolve; });
  let requests = 0;
  const server = createServer(async (req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.url === '/user') {
      if (++requests === 2) ready();
      await gate;
      res.end('{"id":101,"login":"github-local-fixture"}');
    } else res.end('{"installations":[{"id":1,"suspended_at":null,"permissions":{"metadata":"read","issues":"write"}}]}');
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Fixture failed');
  try {
    const owner = await provision(app.db, `test:parallel-reconnect:${randomUUID()}`, 'Parallel reconnect');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1', [owner.workspaceId])).rows[0].id;
    const account = await connectionService(config, app.db, app.fixture).connectFixture(owner, project, 'Parallel account');
    const service = connectionService(config, app.db, { origin: `http://127.0.0.1:${address.port}`, token: 'fixture-replacement' });
    const pending = Promise.allSettled([service.reconnectFixture(owner, project, account.id), service.reconnectFixture(owner, project, account.id)]);
    try { await entered; } finally { release(); }
    const results = await pending;
    assert.equal(results.filter(result => result.status === 'fulfilled').length, 1);
    const rejected = results.find(result => result.status === 'rejected');
    assert.ok(rejected?.status === 'rejected');
    assert.equal(rejected.reason.code, 'CONFLICT');
    assert.equal((await app.db.query('SELECT count(*)::int n FROM credentials WHERE workspace_id=$1', [owner.workspaceId])).rows[0].n, 1);
    assert.equal((await app.db.query("SELECT count(*)::int n FROM audit_events WHERE workspace_id=$1 AND action='connection.fixture_reconnect'", [owner.workspaceId])).rows[0].n, 1);
  } finally {
    release();
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    await app.close();
  }
});
