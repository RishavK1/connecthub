import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { parseConfig } from '../../packages/config/src/index.ts';
import { createPool, type Database } from '../../packages/database/src/index.ts';
import { provision } from '../../packages/database/src/provision.ts';
import { credentialVault } from '../../apps/api/src/modules/vault/vault.ts';
import { serverKeyWrapper } from '../../apps/api/src/modules/vault/server.ts';
import { rewrapCredentialBatch } from '../../apps/api/src/modules/vault/rotation.ts';
const config=parseConfig(process.env);
if(config.APP_MODE!=='local'||new URL(config.DATABASE_URL).port!=='15432')throw new Error('Isolated Compose database required');
test('server vault ciphertext survives persisted recovery and verified rewrap without plaintext payload changes; missing master key fails closed',async()=>{
 const db=createPool(config.DATABASE_URL);
 const owner=await provision(db,`test:server-vault:${randomUUID()}`,'Vault test');
 const project=(await db.query('SELECT id FROM projects WHERE workspace_id=$1 AND is_default',[owner.workspaceId])).rows[0].id;
 const first=randomBytes(32).toString('hex'),next=randomBytes(32).toString('hex');
 const wrapper=(activeKeyId:string,keys:Record<string,string>)=>serverKeyWrapper({mode:'live-test',activeKeyId,keyring:JSON.stringify(keys)});
 const old=wrapper('server-v1',{'server-v1':first});
 const current=wrapper('server-v2',{'server-v1':first,'server-v2':next});
 const context={credentialId:randomUUID(),workspaceId:owner.workspaceId,projectId:project,provider:'github',schemaVersion:1};
 const client=await db.connect();
 try {
  await client.query('BEGIN');
  const envelope=await credentialVault(old).encrypt({token:'synthetic-provider-token'},context);
  await client.query(`INSERT INTO credentials(id,workspace_id,project_id,provider,ciphertext,nonce,tag,wrapped_dek,key_id)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,[context.credentialId,owner.workspaceId,project,context.provider,envelope.ciphertext,envelope.nonce,envelope.tag,envelope.wrapped_dek,envelope.key_id]);
  const saved=(await client.query('SELECT * FROM credentials WHERE id=$1',[context.credentialId])).rows[0];
  const recovered=credentialVault(wrapper('server-v1',{'server-v1':first}));
  assert.deepEqual(await recovered.decrypt(saved,context),{token:'synthetic-provider-token'});
  await assert.rejects(()=>credentialVault(wrapper('server-v2',{'server-v2':next})).decrypt(saved,context),{code:'UNAVAILABLE'});
  const result=await rewrapCredentialBatch({query:client.query.bind(client)} as Database,old,current,{workspaceId:owner.workspaceId,oldKeyId:'server-v1',limit:100});
  assert.equal(result.rotated,1);
  const rotated=(await client.query('SELECT * FROM credentials WHERE id=$1',[context.credentialId])).rows[0];
  assert.deepEqual(rotated.ciphertext,saved.ciphertext);
  assert.notDeepEqual(rotated.wrapped_dek,saved.wrapped_dek);
  assert.equal(rotated.key_id,'server-v2');
  assert.deepEqual(await credentialVault(wrapper('server-v2',{'server-v2':next})).decrypt(rotated,context),{token:'synthetic-provider-token'});
  await assert.rejects(()=>recovered.decrypt(rotated,context),{code:'UNAVAILABLE'});
 } finally {await client.query('ROLLBACK');client.release();await db.end();}
});
