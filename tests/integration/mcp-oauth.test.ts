import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createHash, randomUUID } from 'node:crypto';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { parseConfig } from '../../packages/config/src/index.ts';
import { createApplication } from '../../apps/api/src/app.ts';
import { provision } from '../../packages/database/src/provision.ts';
import { connectionService } from '../../apps/api/src/modules/connections/service.ts';
import { keyService } from '../../apps/api/src/modules/mcp/keys.ts';
import { clerkMcpVerifier, mcpOAuthService } from '../../apps/api/src/modules/mcp/oauth.ts';
import { boundedHttp } from '../../packages/integration-core/src/http.ts';
import { invocationService } from '../../apps/api/src/modules/usage/admission.ts';
const local = parseConfig(process.env);
if (local.APP_MODE !== 'local') throw new Error('Local fixture profile required');

test('MCP OAuth HTTP/SDK: exact resource discovery, authoritative fixture verification, tenant/default project/read bounds, persistent client revocation and API-key compatibility', async () => {
  const subject = `user_${randomUUID().replaceAll('-', '')}`;
  let revoked = false; let outage = false; let missingScope = false; let checks = 0; let currentClient = 'client_fixture';
  const fixture = createServer(async (req, res) => {
    if (req.url !== '/v1/oauth_applications/access_tokens/verify' || req.method !== 'POST') { res.writeHead(404).end(); return; }
    const chunks = [];for await (const chunk of req) chunks.push(chunk);
    const input = JSON.parse(Buffer.concat(chunks).toString()); assert.ok(input.access_token.startsWith('oat_'));
    checks++;res.setHeader('Content-Type','application/json');
    if (outage) { res.writeHead(503).end('{}'); return; }
    res.end(JSON.stringify({ object: 'clerk_idp_oauth_access_token', id: 'oat_synthetic', subject, client_id: currentClient, scopes: missingScope ? ['profile'] : ['mcp:tools'], revoked, expired: false, expiration: Date.now() + 60000, aud: [local.CLERK_MCP_RESOURCE_URL] }));
  });
  await new Promise<void>(resolve => fixture.listen(0,'127.0.0.1',resolve));
  const origin = `http://127.0.0.1:${(fixture.address() as {port:number}).port}`;
  const config = { ...local, MCP_OAUTH_ENABLED: true, MCP_OAUTH_CLIENT_IDS: 'client_fixture', CLERK_ISSUER: 'https://issuer.example', DEVELOPMENT_OWNER_SUBJECTS: subject };
  const verify = clerkMcpVerifier(config, boundedHttp({ base:origin,allowedHosts:[],token:'synthetic',fixture:{mode:'local',exactOrigin:origin},clerkTokenVerification:true }));
  const app = await createApplication(config, { mcpOAuthVerifier: verify });
  const client = new Client({name:'oauth-contract-test',version:'1.0.0'});
  let keyClient: Client | undefined;
  try {
    await app.app.listen(0,'127.0.0.1');const base=`http://127.0.0.1:${app.app.getHttpServer().address().port}`;
    const owner = await provision(app.db,subject,'OAuth owner');const other = await provision(app.db,`user_${randomUUID().replaceAll('-','')}`,'Other');
    const project=(await app.db.query('SELECT id FROM projects WHERE workspace_id=$1',[owner.workspaceId])).rows[0].id;
    const connections=connectionService(local,app.db,app.fixture);
    const account=await connections.connectFixture(owner,project,'OAuth fixture account');
    const service=mcpOAuthService(app.db,config,verify);
    const unauth=await fetch(base+'/mcp',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
    assert.equal(unauth.status,401);assert.ok(unauth.headers.get('www-authenticate')?.includes('/.well-known/oauth-protected-resource/mcp'));
    for(const path of ['/.well-known/oauth-protected-resource','/.well-known/oauth-protected-resource/mcp']){
      const response=await fetch(base+path);assert.equal(response.status,200);const data=await response.json();assert.equal(data.resource,config.CLERK_MCP_RESOURCE_URL);assert.deepEqual(data.authorization_servers,[config.CLERK_ISSUER]);assert.deepEqual(data.scopes_supported,['mcp:tools']);
    }
    await client.connect(new StreamableHTTPClientTransport(new URL(base+'/mcp'),{requestInit:{headers:{Authorization:'Bearer oat_original'}}}));
    assert.equal((await client.listTools()).tools.length,4);
    assert.equal((await client.callTool({name:'github_list_repositories',arguments:{limit:1}})).isError,undefined);
    assert.ok(checks>=3);
    const principal=await service.authenticate('oat_original');assert.equal(principal.projectId,project);assert.equal(principal.allowWrite,false);assert.ok(principal.grantId);assert.equal(principal.keyId,undefined);
    const grants=await service.list(owner);assert.equal(grants.items.length,1);assert.ok(!JSON.stringify(grants).includes('oat_original'));
    assert.equal((await service.list(other)).items.length,0);await assert.rejects(()=>service.revoke(other,principal.grantId!),{code:'NOT_FOUND'});
    currentClient='client_foreign';await assert.rejects(()=>service.authenticate('oat_foreign'),{code:'FORBIDDEN'});currentClient='client_fixture';
    missingScope=true;const missing=await fetch(base+'/mcp',{method:'POST',headers:{Authorization:'Bearer oat_original','Content-Type':'application/json'},body:'{}'});assert.equal(missing.status,403);assert.ok(missing.headers.get('www-authenticate')?.includes('insufficient_scope'));missingScope=false;
    outage=true;const down=await fetch(base+'/mcp',{method:'POST',headers:{Authorization:'Bearer oat_original','Content-Type':'application/json'},body:'{}'});assert.equal(down.status,503);assert.equal(down.headers.get('www-authenticate'),null);outage=false;
    revoked=true;await assert.rejects(()=>service.authenticate('oat_original'),{code:'UNAUTHENTICATED'});revoked=false;
    await service.revoke(owner,principal.grantId!);
    await assert.rejects(()=>service.authenticate('oat_refreshed_after_block'),{code:'FORBIDDEN'});
    const calls=app.fixture.calls.length;
    await assert.rejects(()=>invocationService(app.db,app.redis,connections).invoke(principal,'github_list_repositories',{}),{code:'UNAUTHENTICATED'});assert.equal(app.fixture.calls.length,calls);
    await assert.rejects(()=>client.listTools());
    const key=await keyService(app.db).create(owner,project,{label:'API compatibility',allowWrite:false,expiresInDays:1,allowedToolIds:['github_list_repositories']});
    keyClient=new Client({name:'key-regression',version:'1.0.0'});await keyClient.connect(new StreamableHTTPClientTransport(new URL(base+'/mcp'),{requestInit:{headers:{Authorization:`Bearer ${key.key}`}}}));assert.equal((await keyClient.listTools()).tools.length,1);await keyService(app.db).revoke(owner,project,key.id);
    const rateKey=`mcp:oauth:verification:${createHash('sha256').update(config.CLERK_MCP_RESOURCE_URL).digest('hex')}`;
    await app.redis.set(rateKey,'120','EX',60);const beforeRate=checks;
    const limited=await fetch(base+'/mcp',{method:'POST',headers:{Authorization:'Bearer oat_invalid','Content-Type':'application/json'},body:'{}'});assert.equal(limited.status,429);assert.equal(checks,beforeRate);await app.redis.del(rateKey);
    assert.equal((await fetch(base+'/v1/mcp-grants',{headers:{Authorization:'Bearer oat_original'}})).status,401);
    await connections.disconnect(owner,project,account.id);
  } finally { await client.close();await keyClient?.close();await app.close();await new Promise<void>(resolve=>fixture.close(()=>resolve())); }
});
