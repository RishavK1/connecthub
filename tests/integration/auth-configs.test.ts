import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { parseConfig } from '../../packages/config/src/index.ts';
import { createApplication } from '../../apps/api/src/app.ts';
import { provision } from '../../packages/database/src/provision.ts';
import { authConfigService } from '../../apps/api/src/modules/auth-configs/service.ts';
import { credentialVault, localKeyWrapper } from '../../apps/api/src/modules/vault/vault.ts';
const config = parseConfig(process.env);
if (config.APP_MODE !== 'local' || new URL(config.DATABASE_URL).port !== '15432') throw new Error('Auth config tests require the isolated local Compose database');

test('custom OAuth client secrets are encrypted per tenant, masked in list, validated, and erased on disable', async () => {
  const app = await createApplication(config);
  try {
    const owner = await provision(app.db, `test:auth-config:${randomUUID()}`, 'Auth config test');
    const other = await provision(app.db, `test:auth-config-other:${randomUUID()}`, 'Other auth config test');
    const project = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1 AND is_default', [owner.workspaceId])).rows[0].id;
    const otherProject = (await app.db.query('SELECT id FROM projects WHERE workspace_id=$1 AND is_default', [other.workspaceId])).rows[0].id;
    const service = authConfigService(app.db, credentialVault(localKeyWrapper(config.LOCAL_VAULT_MASTER_KEY, 'local', config.LOCAL_VAULT_KEY_ID)));
    const secret = 'custom-client-secret-value-0123456789';

    const created = await service.create(owner, project, { toolkit: 'notion', clientId: 'notion-custom-client', clientSecret: secret, scopes: ['content:read'] });
    assert.equal(created.toolkit_slug, 'notion');
    assert.equal(created.secretConfigured, true);
    assert.deepEqual(Object.keys(created).sort(), ['client_id', 'id', 'scopes', 'secretConfigured', 'status', 'toolkit_slug', 'type']);
    assert.equal(JSON.stringify(created).includes(secret), false);

    const stored = (await app.db.query('SELECT * FROM credentials WHERE id=$1', [
      (await app.db.query('SELECT encrypted_secret_id FROM auth_configs WHERE id=$1', [created.id])).rows[0].encrypted_secret_id,
    ])).rows[0];
    assert.equal(stored.provider, 'oauth-client:notion');
    assert.equal(stored.ciphertext.includes(Buffer.from(secret)), false);
    const resolved = await service.resolve(owner, project, 'notion');
    assert.equal(resolved?.clientSecret, secret);
    assert.deepEqual(resolved?.scopes, ['content:read']);

    // Secrets and disabled/other-tenant configurations are not readable.
    assert.equal(await service.resolve(other, otherProject, 'notion'), undefined);
    await assert.rejects(() => service.create(other, otherProject, { toolkit: 'notion', clientId: 'x', clientSecret: 'short', scopes: [] }), { code: 'INVALID_INPUT' });
    await assert.rejects(() => service.create(owner, project, { toolkit: 'notion', clientId: 'other', clientSecret: 'another-secret-value', scopes: [] }), { code: 'CONFLICT' });
    await assert.rejects(() => service.create(owner, project, { toolkit: 'github', clientId: 'gh', clientSecret: 'another-secret-value', scopes: ['issues:read', 'not-a-real-scope'] }), { code: 'INVALID_INPUT' });
    assert.equal((await service.list(other, otherProject)).items.length, 0);

    // A connected account prevents disabling until it is disconnected.
    await app.db.query(
      `INSERT INTO connected_accounts(workspace_id,project_id,owner_user_id,auth_config_id,toolkit_slug,provider_account_ref,label,status,scopes,source)
       VALUES($1,$2,$3,$4,'notion',$5,'Bound account','active','["content:read"]','fixture')`,
      [owner.workspaceId, project, owner.userId, created.id, `notion-${randomUUID()}`],
    );
    await assert.rejects(() => service.disable(owner, project, created.id), { code: 'CONFLICT' });
    assert.equal((await service.list(owner, project)).items[0]?.status, 'active');
    await app.db.query("DELETE FROM connected_accounts WHERE auth_config_id=$1", [created.id]);

    const disabled = await service.disable(owner, project, created.id);
    assert.deepEqual(disabled, { disabled: true, alreadyDisabled: false });
    const row = (await app.db.query('SELECT status,encrypted_secret_id FROM auth_configs WHERE id=$1', [created.id])).rows[0];
    assert.equal(row.status, 'disabled');
    assert.equal(row.encrypted_secret_id, null);
    assert.equal((await app.db.query('SELECT count(*)::int n FROM credentials WHERE workspace_id=$1 AND provider=$2', [owner.workspaceId, 'oauth-client:notion'])).rows[0].n, 0);
    assert.equal(await service.resolve(owner, project, 'notion'), undefined);
    assert.deepEqual(await service.disable(owner, project, created.id), { disabled: true, alreadyDisabled: true });
    await assert.rejects(() => service.disable(other, otherProject, created.id), { code: 'NOT_FOUND' });

    // A disabled configuration frees the single active slot.
    const replacement = await service.create(owner, project, { toolkit: 'notion', clientId: 'replacement-client', clientSecret: 'replacement-secret-value', scopes: ['content:read', 'content:insert'] });
    assert.equal(replacement.status, 'active');
    assert.equal((await app.db.query("SELECT count(*)::int n FROM auth_configs WHERE project_id=$1 AND toolkit_slug='notion' AND status='active'", [project])).rows[0].n, 1);
    assert.equal((await app.db.query("SELECT count(*)::int n FROM audit_events WHERE workspace_id=$1 AND action IN ('auth_config.create','auth_config.disable')", [owner.workspaceId])).rows[0].n, 3);
  } finally { await app.close(); }
});
