import { parseConfig } from '../../config/src/index.ts';
import { createPool, transaction } from './index.ts';
import { provision } from './provision.ts';
import { isDeepStrictEqual } from 'node:util';
import { implementedTools } from '../../integrations/src/registry.ts';

const catalog = [
  ['github', 'GitHub', 'Developer', ['github_app'], 'Repository and issue tools.'],
  ['notion', 'Notion', 'Productivity', ['oauth', 'api_key'], 'Pages and bounded block operations.'],
  ['linear', 'Linear', 'Developer', ['oauth', 'api_key'], 'Teams, projects and issues.'],
  ['slack', 'Slack', 'Communication', ['oauth'], 'Channels and conversations with bot membership limits.'],
  ['calendar', 'Google Calendar', 'Productivity', ['oauth'], 'Calendar availability and event tools.'],
  ['sheets', 'Google Sheets', 'Productivity', ['oauth'], 'Bounded spreadsheet ranges and values.'],
  ['gmail', 'Gmail', 'Communication', ['oauth'], 'Messages, threads and explicit draft/send actions.'],
  ['hubspot', 'HubSpot', 'Sales & CRM', ['oauth'], 'Contact and company tools.'],
] as const;
const config = parseConfig(process.env);
const db = createPool(config.DATABASE_URL);
try {
  await transaction(db, async client => {
    for (const [index, [slug, name, category, auth, description]] of catalog.entries()) {
      await client.query(
        `INSERT INTO toolkits(slug,name,description,category,icon,curated_rank,auth_types,availability,version)
         VALUES($1,$2,$3,$4,$1,$5,$6,'unavailable','1.0.0')
         ON CONFLICT(slug) DO UPDATE SET name=EXCLUDED.name,description=EXCLUDED.description,category=EXCLUDED.category,
         icon=EXCLUDED.icon,curated_rank=EXCLUDED.curated_rank,auth_types=EXCLUDED.auth_types,version=EXCLUDED.version`,
        [slug, name, description, category, index, JSON.stringify(auth)],
      );
    }
    for (const tool of implementedTools) {
      const result = await client.query(
        `INSERT INTO tools(toolkit_slug,slug,title,description,risk,required_permissions,current_version,status)
         VALUES($1,$2,$3,$4,$5,$6,$7,'active') ON CONFLICT(slug) DO UPDATE SET title=EXCLUDED.title,description=EXCLUDED.description,
         risk=EXCLUDED.risk,required_permissions=EXCLUDED.required_permissions,current_version=EXCLUDED.current_version,status='active' RETURNING id`,
        [tool.toolkit, tool.slug, tool.title, tool.description, tool.risk, JSON.stringify(tool.requiredPermissions), tool.version],
      );
      const previous = await client.query('SELECT schema FROM tool_versions WHERE tool_id=$1 AND version=$2', [result.rows[0].id, tool.version]);
      if (previous.rows[0] && !isDeepStrictEqual(previous.rows[0].schema, tool.inputSchema)) throw new Error('Published schema changed without version bump');
      await client.query('INSERT INTO tool_versions(tool_id,version,schema,adapter_ref) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING',
        [result.rows[0].id, tool.version, JSON.stringify(tool.inputSchema), `${tool.toolkit}:${tool.slug}`]);
    }
    await client.query("UPDATE toolkits SET availability=$1 WHERE slug IN ('github','notion','linear','slack','calendar','sheets','gmail','hubspot')", [config.APP_MODE === 'local' ? 'available' : 'unavailable']);
  });
  if (config.APP_MODE === 'local') {
    await provision(db, 'local:alice', 'Alice (local demo)');
    await provision(db, 'local:bob', 'Bob (local demo)');
  }
  console.log(`Seed complete: 8 catalog entries, ${implementedTools.length} implemented tools. ${config.APP_MODE === 'local' ? 'Local fixtures enabled.' : 'Provider connections disabled until configured.'} No live connection created.`);
} catch { console.error('Seed failed; no live connection was created.'); process.exitCode = 1; }
finally { await db.end(); }
