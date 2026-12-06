import { test } from 'node:test';
import assert from 'node:assert/strict';
import { credentialVault } from '../../apps/api/src/modules/vault/vault.ts';
import { serverKeyWrapper } from '../../apps/api/src/modules/vault/server.ts';
import { parseConfig, ConfigurationError } from '../../packages/config/src/index.ts';
import { liveDependencies, applicationRuntime } from '../../apps/api/src/runtime.ts';
import type { Database } from '../../packages/database/src/index.ts';
import { webEnvironment } from '../../scripts/web-env.mjs';
const one='1'.repeat(64),two='2'.repeat(64);
const config={APP_MODE:'live-test',VAULT_BACKEND:'server',SERVER_VAULT_KEYRING:JSON.stringify({'server-v1':one}),SERVER_VAULT_ACTIVE_KEY_ID:'server-v1',
 WEB_ORIGIN:'https://app.example.test',API_ORIGIN:'https://api.example.test',NEXT_PUBLIC_API_ORIGIN:'https://api.example.test',CLERK_MCP_RESOURCE_URL:'https://api.example.test/mcp',
 DATABASE_URL:'postgresql://synthetic:synthetic@db.example.test/connect?sslmode=verify-full',REDIS_URL:'rediss://cache.example.test',CLERK_SECRET_KEY:'synthetic',CLERK_ISSUER:'https://auth.example.test',NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY:'pk_test_synthetic'};
const context={credentialId:'credential',workspaceId:'alice',projectId:'default',provider:'github',schemaVersion:1};
const wrapper=(keys:Record<string,string>,activeKeyId='server-v1')=>serverKeyWrapper({mode:'live-test',keyring:JSON.stringify(keys),activeKeyId});
test('server vault authenticates credential context/ciphertext and independently randomized per-credential wrapped keys',async()=>{
 const vault=credentialVault(wrapper({'server-v1':one}));
 const first=await vault.encrypt({token:'synthetic-token'},context),second=await vault.encrypt({token:'synthetic-token'},context);
 assert.notDeepEqual(first.wrapped_dek,second.wrapped_dek);
 assert.notDeepEqual(first.ciphertext,second.ciphertext);
 assert.equal(first.key_id,'server-v1');
 assert.deepEqual(await vault.decrypt(first,context),{token:'synthetic-token'});
 for(const change of [{workspaceId:'bob'},{projectId:'other'},{credentialId:'other'},{provider:'slack'},{schemaVersion:2}]) await assert.rejects(()=>vault.decrypt(first,{...context,...change}));
 const wrapped=Buffer.from(first.wrapped_dek); wrapped[0]=wrapped[0]!^1;
 await assert.rejects(()=>vault.decrypt({...first,wrapped_dek:wrapped},context));
 await assert.rejects(()=>vault.decrypt({...first,key_id:'local-v1'},context));
 await assert.rejects(()=>credentialVault(wrapper({'server-v1':two})).decrypt(first,context));
 const ring=credentialVault(wrapper({'server-v1':one,'server-v2':two},'server-v2'));
 assert.deepEqual(await ring.decrypt(first,context),{token:'synthetic-token'});
 const next=await ring.encrypt({token:'next'},context);assert.equal(next.key_id,'server-v2');
 await assert.rejects(()=>vault.decrypt(next,context));
 await assert.rejects(()=>credentialVault(wrapper({'server-v2':two},'server-v2')).decrypt(first,context));
});
test('server vault selection is explicit, validates complete keyring, rejects ambiguity and remains API-server only',()=>{
 const parsed=parseConfig(config); assert.equal(parsed.AWS_KMS_KEY_ID,'');
 for(const change of [{SERVER_VAULT_KEYRING:''},{SERVER_VAULT_KEYRING:'not-json'},{SERVER_VAULT_KEYRING:JSON.stringify({'server-v1':'default'})},{SERVER_VAULT_KEYRING:JSON.stringify({'local-v1':one})},{SERVER_VAULT_KEYRING:JSON.stringify({'server-v1':one,'server-v2':one})},{SERVER_VAULT_ACTIVE_KEY_ID:'server-missing'},{VAULT_BACKEND:'kms'},{AWS_KMS_KEY_ID:'arn:synthetic'},{LOCAL_VAULT_MASTER_KEY:one}]) assert.throws(()=>parseConfig({...config,...change}),ConfigurationError);
 for(const mode of ['local','auth-test','unexpected'])assert.throws(()=>serverKeyWrapper({mode,keyring:config.SERVER_VAULT_KEYRING,activeKeyId:'server-v1'}));
 const web=webEnvironment(config);assert.equal('SERVER_VAULT_KEYRING' in web,false);assert.equal(JSON.stringify(web).includes(one),false);
});
test('live server vault composition needs no AWS service or fixtures and checks key-id allowlist at startup',async()=>{
 const parsed=parseConfig(config);const live=liveDependencies(parsed);
 assert.deepEqual(live.bindings,[]);assert.equal(live.adapter,undefined);
 const envelope=await live.vault.encrypt({token:'synthetic'},context);assert.equal(envelope.key_id,'server-v1');
 const db={async query(sql:string,values:unknown[]){assert.match(sql,/NOT\(key_id=ANY/);assert.deepEqual(values,['server',['server-v1']]);return{rowCount:0,rows:[]};}} as unknown as Database;
 const runtime=await applicationRuntime(parsed,db);assert.equal(runtime.source,'live');assert.equal(runtime.providers,undefined);await runtime.close();
});
