import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createPool, ownedProject, transaction } from '../../packages/database/src/index.ts';
import { workspaceService } from '../../apps/api/src/modules/workspaces/service.ts';
import { provision } from '../../packages/database/src/provision.ts';
import { prepareDatabaseRoles, scramVerifier, assertRuntimeDatabaseRole } from '../../packages/database/src/roles.ts';
import { migrateDatabase, migrationPlan } from '../../packages/database/src/migrations.ts';
const config = new URL(process.env.DATABASE_URL!);
if (process.env.APP_MODE !== 'local' || config.hostname !== 'localhost' || config.port !== '15432') throw new Error('Disposable Compose database required');

test('managed database roles authenticate with SCRAM; private migrations and runtime deny DDL, history writes and foreign tenant access', async () => {
  const admin = createPool(config.toString());
  const existing = await admin.query("SELECT 1 FROM pg_roles WHERE rolname IN ('connecthub_owner','connecthub_migrator','connecthub_app')");
  assert.equal(existing.rowCount, 0, 'Role test requires isolated Compose roles; existing roles are never removed');
  const name = `connecthub_role_test_${randomBytes(6).toString('hex')}`;
  const target = new URL(config); target.pathname = `/${name}`;
  const runtimePassword = randomBytes(32).toString('base64url');
  const migrationPassword = randomBytes(32).toString('base64url');
  await admin.query(`CREATE DATABASE ${name}`);
  const bootstrap = createPool(target.toString());
  const runtimeUrl = new URL(target); runtimeUrl.username='connecthub_app'; runtimeUrl.password=runtimePassword;
  const migrationUrl = new URL(target); migrationUrl.username='connecthub_migrator'; migrationUrl.password=migrationPassword;
  const runtime = createPool(runtimeUrl.toString());
  const migrator = createPool(migrationUrl.toString());
  try {
    await bootstrap.query('CREATE TABLE public.platform_fixture(id integer)');
    const input = { runtimeVerifier: scramVerifier(runtimePassword), migrationVerifier: scramVerifier(migrationPassword) };
    await prepareDatabaseRoles(bootstrap, input);
    await prepareDatabaseRoles(bootstrap, input);
    assert.deepEqual((await migrationPlan(bootstrap,'connecthub')).map(row=>row.status), ['pending','pending','pending','pending','pending']);
    assert.equal((await migrateDatabase(migrator,true)).length,5);
    assert.deepEqual(await migrateDatabase(migrator,true),[]);
    await assertRuntimeDatabaseRole(runtime);
    const alice=await provision(runtime,'user_roleAlice','Role Alice');
    const bob=await provision(runtime,'user_roleBob','Role Bob');
    assert.notEqual(alice.workspaceId,bob.workspaceId);
    const workspaces=workspaceService(runtime);
    const aliceProjects=await workspaces.projects(alice);
    const bobProjects=await workspaces.projects(bob);
    assert.equal(aliceProjects.length,1);
    assert.equal(bobProjects.length,1);
    assert.notEqual(aliceProjects[0].id,bobProjects[0].id);
    await assert.rejects(()=>ownedProject(runtime,bob,aliceProjects[0].id),{code:'NOT_FOUND'});
    await assert.rejects(()=>workspaces.renameProject(bob,aliceProjects[0].id,'Foreign change'),{code:'NOT_FOUND'});
    await assert.rejects(()=>workspaces.me({...bob,workspaceId:alice.workspaceId}),{code:'UNAUTHENTICATED'});
    await assert.rejects(()=>workspaces.renameWorkspace({...bob,workspaceId:alice.workspaceId},'Foreign change'),{code:'NOT_FOUND'});
    await assert.rejects(()=>transaction(runtime,async client=>{
      await client.query(`INSERT INTO credentials(id,workspace_id,project_id,provider,ciphertext,nonce,tag,wrapped_dek,key_id)
        VALUES(gen_random_uuid(),$1,$2,'github',$3,$4,$5,$6,'synthetic')`,[bob.workspaceId,aliceProjects[0].id,Buffer.from('synthetic'),Buffer.alloc(12),Buffer.alloc(16),Buffer.alloc(60)]);
    }),{code:'23503'});
    const reconnected=createPool(runtimeUrl.toString());
    try {
      const again=await provision(reconnected,'user_roleAlice','Role Alice');
      assert.equal(again.userId,alice.userId);
      assert.equal(again.workspaceId,alice.workspaceId);
      assert.equal((await workspaceService(reconnected).projects(again))[0].id,aliceProjects[0].id);
    } finally { await reconnected.end(); }
    assert.equal((await runtime.query("SELECT current_schema() AS schema")).rows[0].schema,'connecthub');
    await assert.rejects(()=>runtime.query('CREATE TABLE connecthub.forbidden(id integer)'),{code:'42501'});
    await assert.rejects(()=>runtime.query('UPDATE connecthub.schema_migrations SET digest=repeat(\'0\',64)'),{code:'42501'});
    await assert.rejects(()=>runtime.query('SET ROLE connecthub_owner'),{code:'42501'});
    await assert.rejects(()=>runtime.query('SELECT * FROM public.platform_fixture'),{code:'42501'});
    assert.equal((await bootstrap.query('SELECT count(*) FROM public.platform_fixture')).rows[0].count,'0');
    assert.ok((await migrationPlan(runtime,'connecthub')).every(row=>row.status==='applied'));
    await migrator.query('SET ROLE connecthub_owner');
    await migrator.query("UPDATE connecthub.schema_migrations SET digest=repeat('0',64) WHERE name='202612050003_billing'");
    await assert.rejects(()=>migrationPlan(runtime,'connecthub'),/history differs/);
  } finally {
    await Promise.all([runtime.end(),migrator.end(),bootstrap.end()]);
    await admin.query(`DROP DATABASE ${name}`);
    for(const role of ['connecthub_app','connecthub_migrator','connecthub_owner']) await admin.query(`DROP ROLE IF EXISTS ${role}`);
    await admin.end();
  }
});
