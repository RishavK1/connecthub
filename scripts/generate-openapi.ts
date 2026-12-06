import { writeFileSync, mkdirSync } from 'node:fs';
import { managementOpenApi } from '../packages/contracts/src/openapi.ts';
const origin = process.env.API_ORIGIN || 'http://localhost:4000';
mkdirSync('docs', { recursive: true });
writeFileSync('docs/openapi.json', JSON.stringify(managementOpenApi(origin), null, 2) + '\n');
console.log('Generated docs/openapi.json for implemented management routes only. MCP remains an SDK transport, not REST tool invocation.');
