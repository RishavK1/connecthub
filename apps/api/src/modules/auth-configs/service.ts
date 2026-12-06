import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { AppError, authConfigInputSchema, parseInput, type Principal } from '../../../../../packages/contracts/src/index.ts';
import { audit, ownedProject, transaction, type Database } from '../../../../../packages/database/src/index.ts';
import { implementedToolkitSlugs } from '../../../../../packages/integrations/src/registry.ts';
import { githubManifest } from '../../../../../packages/integrations/src/github.ts';
import { notionManifest } from '../../../../../packages/integrations/src/notion.ts';
import { linearManifest } from '../../../../../packages/integrations/src/linear.ts';
import { slackManifest } from '../../../../../packages/integrations/src/slack.ts';
import { calendarManifest } from '../../../../../packages/integrations/src/calendar.ts';
import { sheetsManifest } from '../../../../../packages/integrations/src/sheets.ts';
import { gmailManifest } from '../../../../../packages/integrations/src/gmail.ts';
import { hubspotManifest } from '../../../../../packages/integrations/src/hubspot.ts';
import type { credentialVault } from '../vault/vault.ts';

const manifests = {
  github: githubManifest, notion: notionManifest, linear: linearManifest, slack: slackManifest,
  calendar: calendarManifest, sheets: sheetsManifest, gmail: gmailManifest, hubspot: hubspotManifest,
} as const;

const storedSecret = z.strictObject({ clientSecret: z.string().min(1).max(4096) });

// Per-project custom OAuth client configuration for private development use.
// The secret is encrypted with the same envelope vault as account credentials,
// bound to this tenant/project/toolkit, and is never returned by any route.
export function authConfigService(db: Database, vault: ReturnType<typeof credentialVault>) {
  const permissionsFor = (toolkit: keyof typeof manifests) => manifests[toolkit].permissions as readonly string[];
  return {
    async create(principal: Principal, projectId: string, rawInput: { toolkit: string; clientId: string; clientSecret: string; scopes: string[] }) {
      const input = parseInput(authConfigInputSchema, rawInput);
      if (!(implementedToolkitSlugs as readonly string[]).includes(input.toolkit)) throw new AppError('INVALID_INPUT', 'Unknown toolkit.');
      const toolkit = input.toolkit as keyof typeof manifests;
      const allowed = permissionsFor(toolkit);
      // Scopes are validated against the reviewed manifest, never accepted as
      // arbitrary strings that a provider adapter would later send upstream.
      if (input.scopes.some(scope => !allowed.includes(scope))) throw new AppError('INVALID_INPUT', 'Requested scope is not part of this toolkit manifest.');
      const scopes = input.scopes.length ? [...new Set(input.scopes)] : [...allowed];
      const credentialId = randomUUID();
      const envelope = await vault.encrypt({ clientSecret: input.clientSecret }, {
        credentialId, workspaceId: principal.workspaceId, projectId, provider: `oauth-client:${toolkit}`, schemaVersion: 1,
      });
      return transaction(db, async client => {
        await ownedProject(client, principal, projectId, true);
        const exists = await client.query(
          "SELECT 1 FROM auth_configs WHERE workspace_id=$1 AND project_id=$2 AND toolkit_slug=$3 AND type='custom' AND status='active'",
          [principal.workspaceId, projectId, toolkit],
        );
        if (exists.rowCount) throw new AppError('CONFLICT', 'An active custom OAuth client already exists for this toolkit. Disable it before adding a replacement.', 409);
        await client.query(
          `INSERT INTO credentials(id,workspace_id,project_id,provider,ciphertext,nonce,tag,wrapped_dek,key_id,version,schema_version)
           VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,1,1)`,
          [credentialId, principal.workspaceId, projectId, `oauth-client:${toolkit}`, envelope.ciphertext, envelope.nonce, envelope.tag, envelope.wrapped_dek, envelope.key_id],
        );
        const result = await client.query<{ id: string; toolkit_slug: string; type: string; client_id: string; scopes: string[]; status: string }>(
          `INSERT INTO auth_configs(workspace_id,project_id,toolkit_slug,type,client_id,encrypted_secret_id,scopes,status)
           VALUES($1,$2,$3,'custom',$4,$5,$6,'active')
           RETURNING id,toolkit_slug,type,client_id,scopes,status`,
          [principal.workspaceId, projectId, toolkit, input.clientId, credentialId, JSON.stringify(scopes)],
        );
        await audit(client, principal, 'auth_config.create', 'auth_config', result.rows[0]!.id);
        return { ...result.rows[0]!, secretConfigured: true };
      });
    },
    async list(principal: Principal, projectId: string) {
      await ownedProject(db, principal, projectId);
      return {
        items: (await db.query(
          `SELECT id,toolkit_slug,type,client_id,scopes,status,encrypted_secret_id IS NOT NULL AS secret_configured
           FROM auth_configs WHERE workspace_id=$1 AND project_id=$2 ORDER BY toolkit_slug,type,id LIMIT 100`,
          [principal.workspaceId, projectId],
        )).rows.map(row => ({
          id: row.id, toolkit_slug: row.toolkit_slug, type: row.type, client_id: row.client_id,
          scopes: row.scopes, status: row.status, secretConfigured: row.secret_configured,
        })),
        nextCursor: null,
      };
    },
    async disable(principal: Principal, projectId: string, authConfigId: string) {
      return transaction(db, async client => {
        await ownedProject(client, principal, projectId, true);
        const config = (await client.query<{ encrypted_secret_id: string | null; status: string; toolkit_slug: string }>(
          'SELECT encrypted_secret_id,status,toolkit_slug FROM auth_configs WHERE workspace_id=$1 AND project_id=$2 AND id=$3 FOR UPDATE',
          [principal.workspaceId, projectId, authConfigId],
        )).rows[0];
        if (!config) throw new AppError('NOT_FOUND', 'Auth configuration unavailable.', 404);
        if (config.status === 'disabled') return { disabled: true, alreadyDisabled: true };
        // Existing connections may still be usable until disconnected, but
        // they must not silently keep referencing a deleted client secret.
        const connected = await client.query(
          "SELECT 1 FROM connected_accounts WHERE workspace_id=$1 AND project_id=$2 AND auth_config_id=$3 AND status<>'revoked' LIMIT 1",
          [principal.workspaceId, projectId, authConfigId],
        );
        if (connected.rowCount) throw new AppError('CONFLICT', 'Disconnect accounts using this configuration before disabling it.', 409);
        await client.query("UPDATE auth_configs SET status='disabled',encrypted_secret_id=NULL WHERE workspace_id=$1 AND project_id=$2 AND id=$3", [principal.workspaceId, projectId, authConfigId]);
        if (config.encrypted_secret_id) await client.query(
          'DELETE FROM credentials WHERE workspace_id=$1 AND project_id=$2 AND id=$3 AND provider=$4',
          [principal.workspaceId, projectId, config.encrypted_secret_id, `oauth-client:${config.toolkit_slug}`],
        );
        await audit(client, principal, 'auth_config.disable', 'auth_config', authConfigId);
        return { disabled: true, alreadyDisabled: false };
      });
    },
    // Trusted composition only. The decrypted secret must never cross an HTTP
    // boundary; it is used to construct a provider adapter in-process.
    async resolve(principal: Principal, projectId: string, toolkit: string) {
      await ownedProject(db, principal, projectId);
      const row = (await db.query<{
        id: string; client_id: string; scopes: string[]; encrypted_secret_id: string;
        ciphertext: Buffer; nonce: Buffer; tag: Buffer; wrapped_dek: Buffer; key_id: string; version: number; schema_version: number;
      }>(
        `SELECT a.id,a.client_id,a.scopes,a.encrypted_secret_id,c.ciphertext,c.nonce,c.tag,c.wrapped_dek,c.key_id,c.version,c.schema_version
         FROM auth_configs a JOIN credentials c ON c.id=a.encrypted_secret_id AND c.workspace_id=a.workspace_id AND c.project_id=a.project_id
         WHERE a.workspace_id=$1 AND a.project_id=$2 AND a.toolkit_slug=$3 AND a.type='custom' AND a.status='active'`,
        [principal.workspaceId, projectId, toolkit],
      )).rows[0];
      if (!row) return undefined;
      const value = storedSecret.parse(await vault.decrypt(
        { ciphertext: row.ciphertext, nonce: row.nonce, tag: row.tag, wrapped_dek: row.wrapped_dek, key_id: row.key_id, version: row.version, schema_version: row.schema_version },
        { credentialId: row.encrypted_secret_id, workspaceId: principal.workspaceId, projectId, provider: `oauth-client:${toolkit}`, schemaVersion: row.schema_version },
      ));
      return { id: row.id, clientId: row.client_id, clientSecret: value.clientSecret, scopes: row.scopes };
    },
  };
}
