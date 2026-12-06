import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { mkdirSync, writeFileSync } from 'node:fs';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { parseConfig } from '../packages/config/src/index.ts';
import { createApplication } from '../apps/api/src/app.ts';
import { provision } from '../packages/database/src/provision.ts';
import { connectionService } from '../apps/api/src/modules/connections/service.ts';
import { keyService } from '../apps/api/src/modules/mcp/keys.ts';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' || new URL(config.DATABASE_URL).port !== '15432') throw new Error('Load test requires isolated local Compose database');
const application = await createApplication(config);
const clients: Client[] = [];
try {
  await application.app.listen(0, '127.0.0.1');
  const address = application.app.getHttpServer().address();
  const url = new URL(`http://127.0.0.1:${address.port}/mcp`);
  const owner = await provision(application.db, `test:load:${randomUUID()}`, 'Local load test');
  const project = (await application.db.query('SELECT id FROM projects WHERE workspace_id=$1 AND is_default', [owner.workspaceId])).rows[0].id;
  const connections = connectionService(config, application.db, application.fixture);
  const account = await connections.connectFixture(owner, project, 'Load fixture');
  const keys = keyService(application.db);
  const key = await keys.create(owner, project, { label: '50-client local test', allowWrite: false, expiresInDays: 1 });
  await Promise.all(Array.from({ length: 50 }, async () => {
    const client = new Client({ name: 'local-load-test', version: '0.1.0' });
    clients.push(client);
    await client.connect(new StreamableHTTPClientTransport(url, { requestInit: { headers: { Authorization: `Bearer ${key.key}` } } }));
  }));
  const samples: number[] = [];
  const outcomes = await Promise.all(clients.map(async client => {
    const start = performance.now();
    const result = await client.callTool({ name: 'github_list_repositories', arguments: { limit: 20 } });
    samples.push(performance.now() - start);
    return result.isError ? 'rejected' : 'success';
  }));
  const success = outcomes.filter(outcome => outcome === 'success').length;
  const count = (await application.db.query('SELECT admitted_count FROM usage_months WHERE workspace_id=$1', [owner.workspaceId])).rows[0]?.admitted_count ?? 0;
  const calls = (await application.db.query('SELECT count(*)::int count FROM tool_calls WHERE workspace_id=$1', [owner.workspaceId])).rows[0].count;
  if (success !== count || calls !== success || count > 30) throw new Error('Load test quota/admission invariant failed');
  samples.sort((a, b) => a - b);
  const report = {
    timestamp: new Date().toISOString(), node: process.version, clients: 50, plan: 'free',
    concurrencyLimit: 3, ratePerMinute: 30, success, rejected: 50 - success, admittedCount: count, recordedCalls: calls,
    sdkRoundtripP50Ms: Number(samples[Math.ceil(samples.length * 0.5) - 1]!.toFixed(2)),
    sdkRoundtripP95Ms: Number(samples[Math.ceil(samples.length * 0.95) - 1]!.toFixed(2)),
    gatewayOverheadTargetMs: 250,
    targetVerdict: 'not_measured: SDK wall time includes provider/DB/network and rejected calls; not evidence of isolated gateway overhead',
    note: 'Free concurrency/rate denials are expected; no real provider calls or paid resources.',
  };
  mkdirSync('test-results', { recursive: true });
  writeFileSync('test-results/load-local.json', JSON.stringify(report, null, 2) + '\n');
  console.log(JSON.stringify(report, null, 2));
  await keys.revoke(owner, project, key.id);
  await connections.disconnect(owner, project, account.id);
} finally { for (const client of clients) await client.close(); await application.close(); }
